// SPDX-License-Identifier: Apache-2.0

namespace mysql;

import std;
import binary;

struct Cursor { data: const u8[:], pos: i64, bad: bool = false }

struct Packet { seq: u64, body: const u8[:] }

fn read_bytes(c: Cursor&, n: i64) -> const u8[:] {
    guard !c.bad && binary::range_ok(c.data, c.pos, n) else {
        c.bad = true;
        return c.data[..0];
    }
    let start = c.pos;
    c.pos += n;
    return c.data[start..c.pos];
}

fn read_uint(c: Cursor&, n: i64) -> u64 {
    var sum: u64 = 0;
    for b, i in c.read_bytes(n) {
        sum += b as u64 << 8 * i;
    }
    return sum;
}

fn read_lenenc(c: Cursor&) -> u64 {
    let first = c.read_uint(1);
    if first < 0xfb { return first; }
    if first == 0xfc { return c.read_uint(2); }
    if first == 0xfd { return c.read_uint(3); }
    if first == 0xfe { return c.read_uint(8); }

    c.bad = true;
    return 0;
}

fn read_cstring(c: Cursor&) -> const u8[:] {
    for b, i in c.data[c.pos..] {
        if b == 0 {
            let text = c.read_bytes(i);
            c.read_bytes(1);
            return text;
        }
    }
    c.bad = true;
    return c.data[..0];
}

fn read_rest(c: Cursor&) -> const u8[:] {
    return c.read_bytes(c.data.len - c.pos);
}

fn read_packet(c: Cursor&) -> Packet {
    let length = c.read_uint(3);
    let number = c.read_uint(1);
    let body = c.read_bytes(length as i64);

    return Packet { seq: number, body: body };
}

fn put_uint(out: u8[>..]&, value: u64, n: i64) {
    var rest = value;
    for _ in 0..n {
        out.push(rest as! u8);
        rest >>= 8;
    }
}

// Writes nothing and returns false when the text has a 0 inside: the server
// would take it for the end and read the rest as the next field.
fn put_cstring(out: u8[>..]&, text: const u8[:]) -> bool {
    for b in text {
        if b == 0 { return false; }
    }
    out.append(text);
    out.push(0);
    return true;
}

fn put_lenenc(out: u8[>..]&, value: u64) {
    if value < 0xfb {
        out.put_uint(value, 1);
    } else if value <= 0xffff {
        out.push(0xfc);
        out.put_uint(value, 2);
    } else if value <= 0xffffff {
        out.push(0xfd);
        out.put_uint(value, 3);
    } else {
        out.push(0xfe);
        out.put_uint(value, 8);
    }
}

// The length has 3 bytes, and 0xffffff means that the next packet continues
// this one, which isn't supported yet.
let MAX_BODY = 0xfffffe;

// Writes nothing and returns false when the body is too long for one packet.
fn put_packet(out: u8[>..]&, seq: u64, body: const u8[:]) -> bool {
    if body.len > MAX_BODY { return false; }
    out.put_uint(body.len as u64, 3);
    out.put_uint(seq, 1);
    out.append(body);
    return true;
}
