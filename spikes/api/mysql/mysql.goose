// SPDX-License-Identifier: Apache-2.0
//
// The library's API as a sketch: the signatures typecheck, the bodies are stubs
// (query sends no real packet and reads no real row). ../api_example.goose uses it:
//
//   goose check spikes/api/api_example.goose
namespace mysql;

import std;
import binary;

struct Error { code: i64, state: u8[..5], message: u8[] }

let CLIENT_ERROR: i64 = 0;
let DUPLICATE_KEY: i64 = 1062;

enum Tls { Verify, VerifyCa, Unverified, Off }

struct Config {
    host:     u8[..255] = "127.0.0.1",
    port:     i32       = 3306,
    socket:   u8[..107] = "",
    user:     u8[..96]  = "",
    password: u8[..255] = "",
    database: u8[..64]  = "",
    tls:      Tls       = Tls.Verify,
    ca_file:  u8[..255] = "",
    timeout_ms: i32     = 10000,
}

// Dates keep the server's fields: no time zone is guessed.
struct DateTime { year: i32, month: u8, day: u8, hour: u8, minute: u8, second: u8, micros: u32 }
struct Decimal { text: u8[..67] }
struct Null {}
let NULL = Null {};

// The protocol's state: fixed-size, no I/O.
struct Conn { seq: u8 = 0, caps: u32 = 0, status: u16 = 0, columns: i32 = 0, nonce: u8[..20] = [] }

struct Db<T> { t: T, c: Conn, at: i64 = 0, input: u8[>..] }
struct Row { c: const Conn&, body: const u8[:] }

fn run<F>() -> Error[] { F(); return []; }
fn fail(code: i64, state: const u8[:], message: const u8[:]) {
    var s: u8[..5] = [];
    s.append(state[..min(state.len, 5)]);
    return [Error { code: code, state: s, message: message }] from run;
}
fn fail(message: const u8[:]) { fail(CLIENT_ERROR, "HY000", message); }

// Parameters, by overload: an unsupported type doesn't compile.
fn param(out: u8[>..]&, v: i64)          { out.push(8);   out.push(0); }
fn param(out: u8[>..]&, v: u64)          { out.push(8);   out.push(0x80); }
fn param(out: u8[>..]&, v: f64)          { out.push(5);   out.push(0); }
fn param(out: u8[>..]&, v: bool)         { out.push(1);   out.push(0); }
fn param(out: u8[>..]&, v: const u8[:])  { out.push(253); out.push(0); out.append(v); }
fn param(out: u8[>..]&, v: DateTime)     { out.push(12);  out.push(0); }
fn param(out: u8[>..]&, v: Decimal)      { out.push(246); out.push(0); out.append(v.text); }
fn param(out: u8[>..]&, v: Null)         { out.push(6);   out.push(0); }

fn query<F, T>(db: Db<T>&, sql: const u8[:]) -> i64 {
    guard mysql::send(db.t, sql) else { fail("the connection broke"); }
    let r = Row { c: db.c, body: "" };
    F(r);
    return 1;
}
fn query<F, T>(db: Db<T>&, sql: const u8[:], p1) -> i64 {
    var out: u8[>..] = [];
    param(out, p1);
    return query(db, sql, F);
}
fn query<F, T>(db: Db<T>&, sql: const u8[:], p1, p2) -> i64 {
    var out: u8[>..] = [];
    param(out, p1);
    param(out, p2);
    return query(db, sql, F);
}
fn exec<T>(db: Db<T>&, sql: const u8[:]) -> i64 { return query(db, sql) { r => }; }
fn exec<T>(db: Db<T>&, sql: const u8[:], p1) -> i64 { return query(db, sql, p1) { r => }; }
fn exec<T>(db: Db<T>&, sql: const u8[:], p1, p2) -> i64 { return query(db, sql, p1, p2) { r => }; }

fn int(r: const Row&, i: i64) -> i64 { r.body.len + i }
fn text(r: const Row&, i: i64) -> const u8[:] { r.body }
fn is_null(r: const Row&, i: i64) -> bool { r.body.len == i }
fn index_of(r: const Row&, name: const u8[:]) -> i64 { name.len }

// A column into a field, by the field's type: a field no overload takes doesn't
// compile. Text goes into a bounded field, u8[..256], and one that doesn't fit is
// an error: appending past the bound would abort the program. The bound is needed
// because row_as starts from default<S>(), which takes fixed-size structs only.
// Once a release has const for <N, A, U>, fields can be plain u8[] as well.
fn read_into(r: const Row&, i: i64, out: i64&) { out = int(r, i); }
fn read_into(r: const Row&, i: i64, out: bool&) { out = int(r, i) != 0; }
fn read_into<T>(r: const Row&, i: i64, out: T&) {
    let t = text(r, i);
    guard t.len <= out.cap else { fail(str("column ", i, " has ", t.len, " bytes, the field takes ", out.cap)); }
    out.clear();
    out.append(t);
}

// A row as a struct of fixed size, columns matched to fields by name.
fn row_as<S>(r: const Row&) -> S {
    var s = default<S>();
    const for <N, A> in fields<S> { read_into(r, index_of(r, N), s.A); }
    return s;
}

fn transaction<F, T>(db: Db<T>&) -> Error[] {
    let failed = run() {
        exec(db, "START TRANSACTION");
        var undo = true;
        defer if undo { mysql::send(db.t, "ROLLBACK"); };
        for e in run(F) { fail(e.code, e.state, e.message); }
        exec(db, "COMMIT");
        undo = false;
    };
    return failed;
}
