// SPDX-License-Identifier: Apache-2.0
//
// Spike 1: does a login to MySQL 9.7 work from Goose, over the packages that
// exist? Greeting, TLS, caching_sha2_password's three paths, one text query and
// one prepared statement. A throwaway: no pool, no packets past 16 MB, and any
// failure ends the program.
//
//   MYSQL_HOST (an IP or a name)  MYSQL_PORT  MYSQL_USER  MYSQL_PASSWORD
//   MYSQL_DATABASE  MYSQL_CA (the server's ca.pem, for mode tls)
//
//   goose build -o build/login spikes/spike_login.goose
//   ./build/login tls | plain | rsa
//
// Mode rsa asks the server for its key over an open connection, so whoever sits
// in between can hand over their own: for a test server only.
//
// Run with Goose v2026.6 against MySQL 9.7.4: all three modes log in.
//
// The table it reads:
//   CREATE TABLE items(id BIGINT PRIMARY KEY AUTO_INCREMENT, name VARCHAR(64) NOT NULL,
//     price DECIMAL(10,2), qty INT UNSIGNED, note TEXT NULL, made DATETIME(6), f DOUBLE);
//   INSERT INTO items(name, price, qty, note, made, f) VALUES
//     ('gęś', 12.50, 3, NULL, '2026-12-27 13:00:00.123456', 1.5),
//     ('kaczka', 7.99, 4000000000, 'x', '2026-01-02 00:00:00', -0.25);
import std;
import os;
import binary;
import base64;
import net from "SorinS/goose-net@v1.0.0";
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.bignum.sha256;
import crypto.bignum.rsa;
import crypto.asn1;
import crypto.x509;
import crypto.x509.pool;
import crypto.x509.verify;
import crypto.tls;
import crypto.tls.handshake;

const CLIENT_LONG_PASSWORD: u32 = 1;
const CLIENT_CONNECT_WITH_DB: u32 = 8;
const CLIENT_PROTOCOL_41: u32 = 512;
const CLIENT_SSL: u32 = 2048;
const CLIENT_TRANSACTIONS: u32 = 8192;
const CLIENT_SECURE_CONNECTION: u32 = 32768;
const CLIENT_PLUGIN_AUTH: u32 = 524288;
const CLIENT_DEPRECATE_EOF: u32 = 16777216;

// ---- the wire: append little-endian, length-encoded integers
fn put_le(out: u8[>..]&, v: u64, n: i64) {
    for i in 0..n { out.push((v >> (8 * i as u64)) as! u8); }
}
fn put_lenenc(out: u8[>..]&, s: const u8[:]) {
    if s.len < 251 { out.push(s.len as! u8); }
    else if s.len < 65536 { out.push(0xfc); put_le(out, s.len as u64, 2); }
    else if s.len < 16777216 { out.push(0xfd); put_le(out, s.len as u64, 3); }
    else { out.push(0xfe); put_le(out, s.len as u64, 8); }
    out.append(s);
}
fn lenenc(b: const u8[:], at: i64) -> i64, i64 {
    let f = b[at] as i64;
    if f < 0xfb { return f, at + 1; }
    if f == 0xfb { return -1, at + 1; }
    let n = if f == 0xfc { 2 } else if f == 0xfd { 3 } else { 8 };
    var v = 0;
    for i in 0..n { v = v | (b[at + 1 + i] as i64 << (8 * i)); }
    return v, at + 1 + n;
}
// The text up to a NUL, without it (binary::read_cstring is newer than v2026.6).
fn cstring(b: const u8[:], at: i64) -> const u8[:], bool {
    var end = at;
    while end < b.len && b[end] != 0 { end++; }
    guard end < b.len else { return "", false; }
    return b[at..end], true;
}
fn frame(out: u8[>..]&, seq: u8, body: const u8[:]) {
    put_le(out, body.len as u64, 3); out.push(seq); out.append(body);
}

// XOR(SHA256(pw), SHA256(SHA256(SHA256(pw)) + nonce))
fn scramble(pw: const u8[:], nonce: const u8[:]) -> u8[32] {
    let a = bignum::sha256(pw);
    let b = bignum::sha256(a);
    var s = bignum::sha256_init();
    bignum::sha256_update(s, b);
    bignum::sha256_update(s, nonce);
    var c = bignum::sha256_final(s);
    for i in 0..32 { c[i] = c[i] ^ a[i]; }
    return c;
}

root struct Link {
    fd: i64 = -1,
    secure: bool = false,
    seq: u8 = 0,
    conn: tls::Conn,
    cfg: tls::ClientConfig,
    raw: u8[>..] = [],     // decrypted bytes not yet consumed
    pkt: u8[>..] = [],     // the current packet's body
}

fn setting(name: const u8[:], other: const u8[:]) -> u8[>..] {
    var v: u8[>..] = [];
    guard env(name, v) && v.len > 0 else { v.clear(); v.append(other); return v; }
    return v;
}

fn die(why) { write_stderr(str("spike: ", why, "\n")); exit(1); }

fn send_plain(l: Link&, bytes: const u8[:]) {
    if l.secure {
        var out: u8[>..] = [];
        guard tls::send(l.conn, bytes, out) else { die("tls send"); }
        guard net::write(l.fd, out, 5000) >= 0 else { die("write"); }
    } else {
        guard net::write(l.fd, bytes, 5000) >= 0 else { die("write"); }
    }
}
fn fill(l: Link&) {
    var buf: u8[16384] = [0; 16384];
    let n = net::read(l.fd, buf, 5000);
    guard n > 0 else { die(str("read ", n)); }
    if l.secure {
        var out: u8[>..] = [];
        guard tls::feed(l.conn, l.cfg, buf[..n], out, l.raw) >= 0 else { die("tls feed"); }
        if out.len > 0 { net::write(l.fd, out, 5000); }
    } else { l.raw.append(buf[..n]); }
}
// One packet's body into l.pkt (no 16 MB continuation here)
fn next(l: Link&) {
    while l.raw.len < 4 { fill(l); }
    let n = l.raw[0] | (l.raw[1] as i64 << 8) | (l.raw[2] as i64 << 16);
    l.seq = l.raw[3] + 1;
    while l.raw.len < 4 + n { fill(l); }
    l.pkt.clear();
    l.pkt.append(l.raw[4..4 + n]);
    var rest: u8[>..] = [];
    rest.append(l.raw[4 + n..]);
    l.raw.clear();
    l.raw.append(rest);
}
fn put(l: Link&, body: const u8[:]) {
    var out: u8[>..] = [];
    frame(out, l.seq, body);
    l.seq = l.seq + 1;
    send_plain(l, out);
}
fn command(l: Link&, body: const u8[:]) { l.seq = 0; put(l, body); }
fn check(l: Link&, what: const u8[:]) {
    if l.pkt[0] == 0xff {
        die(str(what, ": ", binary::u16le(l.pkt, 1), " ", l.pkt[4..9], " ", l.pkt[9..]));
    }
}

fn main() {
    let a = args();
    guard a.len == 2 else { die("usage: login tls|plain|rsa"); }
    let mode = a[1];
    let port, pok0 = parse_int(setting("MYSQL_PORT", "3306"));
    let blank = tls::ClientConfig { .. };
    var l = Link { conn: tls::client(blank), cfg: tls::ClientConfig { .. } };
    l.fd = net::dial(setting("MYSQL_HOST", "127.0.0.1"), port as! i32, 5000);
    guard l.fd >= 0 else { die("dial"); }
    next(l); check(l, "greeting");
    let p = l.pkt[..];
    let ver, vok = cstring(p, 1);
    var at = 1 + ver.len + 1 + 4;
    var nonce: u8[>..] = [];
    nonce.append(p[at..at + 8]);
    at += 9;
    let caps = binary::u16le(p, at) | (binary::u16le(p, at + 5) as u32 << 16);
    let alen = p[at + 7] as i64;
    at += 18;
    nonce.append(p[at..at + 12]);
    let plug, pok = cstring(p, at + 13);
    print("server ", ver, " plugin ", plug, " nonce ", nonce.len, " auth-len ", alen, " ssl ", (caps & CLIENT_SSL) != 0,
          " deprecate-eof ", (caps & CLIENT_DEPRECATE_EOF) != 0);

    var want = CLIENT_LONG_PASSWORD | CLIENT_PROTOCOL_41 | CLIENT_TRANSACTIONS | CLIENT_SECURE_CONNECTION
             | CLIENT_PLUGIN_AUTH | CLIENT_DEPRECATE_EOF | CLIENT_CONNECT_WITH_DB;
    if mode == "tls" { want = want | CLIENT_SSL; }
    var head: u8[>..] = [];
    put_le(head, want, 4); put_le(head, 16777216, 4); head.push(255);
    for _ in 0..23 { head.push(0); }
    if mode == "tls" {
        // Bytes that came before TLS would be read as decrypted ones after it.
        guard l.raw.len == 0 else { die("the server sent data before TLS"); }
        put(l, head);                       // SSLRequest: the first 32 bytes only
        var pem: u8[>..] = [];
        guard read_file(setting("MYSQL_CA", "ca.pem"), pem) else { die("no ca"); }
        var pool = x509::new_pool();
        print("roots ", x509::pool_add_pem(pool, pem));
        l.cfg.verify = false;               // MySQL's own certificate names no host: the chain is checked below
        l.conn = tls::client(l.cfg);
        var out: u8[>..] = [];
        guard tls::start(l.conn, l.cfg, out) >= 0 else { die("tls start"); }
        net::write(l.fd, out, 5000);
        while !tls::connected(l.conn) {
            var buf: u8[16384] = [0; 16384];
            let n = net::read(l.fd, buf, 5000);
            guard n > 0 else { die("tls read"); }
            out.clear();
            let r = tls::feed(l.conn, l.cfg, buf[..n], out, l.raw);
            if out.len > 0 { net::write(l.fd, out, 5000); }
            guard r >= 0 else { die(str("tls alert ", tls::last_alert(l.conn))); }
        }
        // VerifyCa: the chain, not the name, and before the password goes out.
        let chain = tls::peer_certificates(l.conn);
        let leaf, lok = asn1::read(chain, 0, chain.len);
        guard lok else { die("the server's certificate doesn't parse"); }
        let bad = x509::verify_with_roots(chain[..leaf.end], chain[leaf.end..], pool, time_ns() / 1000000000, "");
        guard bad == x509::OK else { die(str("the server's certificate is not from this CA: ", bad)); }
        l.secure = true;
        print("tls version ", tls::version(l.conn) as i64);
    }
    var pw: u8[>..] = [];
    pw.append(setting("MYSQL_PASSWORD", ""));
    var login: u8[>..] = [];
    login.append(head);
    login.append(setting("MYSQL_USER", "goose")); login.push(0);
    let s = scramble(pw, nonce);
    login.push(32); login.append(s);
    login.append(setting("MYSQL_DATABASE", "shop")); login.push(0);
    login.append("caching_sha2_password"); login.push(0);
    put(l, login);
    loop {
        next(l); check(l, "login");
        if l.pkt[0] == 0 { print("login OK"); break; }
        if l.pkt[0] == 1 && l.pkt[1] == 3 { print("fast auth (cache hit)"); continue; }
        if l.pkt[0] == 1 && l.pkt[1] == 4 {
            print("full auth (cache miss)");
            pw.push(0);
            if mode == "tls" { put(l, pw); continue; }
            guard mode == "rsa" else { die("needs TLS or the server's RSA key"); }
            put(l, [2 as u8]);
            next(l); check(l, "key");
            guard l.pkt[0] == 1 else { die("no key"); }
            let key, kok = rsa_from_pem(l.pkt[1..]);
            guard kok else { die("bad key"); }
            for i in 0..pw.len { pw[i] = pw[i] ^ nonce[i % 20]; }
            let ct = bignum::rsa_encrypt_oaep(key, pw, bignum::HASH_SHA1);   // MySQL's OAEP is SHA-1
            print("rsa ciphertext ", ct.len);
            put(l, ct);
            continue;
        }
        die(str("auth packet ", l.pkt[0]));
    }

    var q: u8[>..] = [];
    q.push(3); q.append("SELECT id, name, price, qty, note, made, f FROM items");
    command(l, q);
    next(l); check(l, "query");
    let cols, _ = lenenc(l.pkt, 0);
    for _ in 0..cols { next(l); }
    loop {
        next(l); check(l, "row");
        if l.pkt[0] == 0xfe && l.pkt.len < 16777215 { break; }
        var line: u8[>..] = [];
        var k = 0;
        for _ in 0..cols {
            let n, v = lenenc(l.pkt, k);
            if n < 0 { line.append("NULL | "); k = v; }
            else { line.append(l.pkt[v..v + n]); line.append(" | "); k = v + n; }
        }
        print("text: ", line);
    }

    q.clear();
    q.push(0x16); q.append("SELECT id, qty, f FROM items WHERE id = ? AND name = ?");
    command(l, q);
    next(l); check(l, "prepare");
    let stmt = binary::u32le(l.pkt, 1);
    let ncol = binary::u16le(l.pkt, 5) as i64;
    let npar = binary::u16le(l.pkt, 7) as i64;
    for _ in 0..ncol + npar { next(l); }
    q.clear();
    q.push(0x17); put_le(q, stmt, 4); q.push(0); put_le(q, 1, 4);
    q.push(0);                              // null bitmap, two parameters
    q.push(1);                              // types follow
    q.push(8); q.push(0); q.push(253); q.push(0);
    put_le(q, 2, 8);
    put_lenenc(q, "kaczka");
    command(l, q);
    next(l); check(l, "execute");
    let bc, _ = lenenc(l.pkt, 0);
    for _ in 0..bc { next(l); }
    loop {
        next(l); check(l, "binary row");
        if l.pkt[0] == 0xfe { break; }
        let r = l.pkt[2..];                 // header, then a (cols + 9) / 8 byte bitmap
        print("binary: id ", binary::u64le(r, 0), " qty ", binary::u32le(r, 8), " f ", binary::read_f64le(r, 12));
    }
    net::close(l.fd);
}

fn rsa_from_pem(pem: const u8[:]) -> bignum::RsaPublicKey, bool {
    var der: u8[>..] = [];
    // SubjectPublicKeyInfo of a 2048-bit key: a fixed prefix before the modulus
    let from = find(pem, "-----BEGIN PUBLIC KEY-----") + 26;
    let to = find(pem, "-----END");
    var b64: u8[>..] = [];
    for c in pem[from..to] { if c != '\n' && c != '\r' { b64.push(c); } }
    base64::decode(der, b64);
    return bignum::rsa_public_from_bytes(der[33..289], [1 as u8, 0, 1]);
}
