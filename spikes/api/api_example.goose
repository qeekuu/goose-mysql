// SPDX-License-Identifier: Apache-2.0
//
// How a program would use the library (stubs: see mysql/mysql.goose).
import std;
import mysql from "./mysql";

struct Wire { fd: i64 = -1 }
fn mysql::send(t: Wire&, bytes: const u8[:]) -> bool { t.fd != 0 && bytes.len > 0 }
fn mysql::receive(t: Wire&, into: u8[>..]&) -> bool { false }
fn mysql::close(t: Wire&) { t.fd = -1; }

// name: at most 256 bytes, which is VARCHAR(64) in utf8mb4.
struct Item { id: i64, name: u8[..256], sold: bool }

fn main() {
    var db = mysql::Db<Wire> { t: Wire { .. }, c: mysql::Conn { .. }, input: [] };
    let failed = mysql::run() {
        db.query("SELECT id, name, sold FROM items WHERE price < ? AND name <> ?", 50, "x") { r =>
            let it = mysql::row_as<Item>(r);
            print(it.id, " ", it.name);
        };
        db.exec("UPDATE items SET qty = qty - 1 WHERE id = ?", 7);
        let undone = db.transaction() {
            db.exec("UPDATE items SET qty = qty - 1 WHERE id = ?", 7);
            db.exec("INSERT INTO log(item, note) VALUES (?, ?)", 7, mysql::NULL);
        };
        for e in undone { print("rolled back: ", e.message); }
    };
    for e in failed { print(e.code, " ", e.state, ": ", e.message); }
    mysql::close(db.t);
}
