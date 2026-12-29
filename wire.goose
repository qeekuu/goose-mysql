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
