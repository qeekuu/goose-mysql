// SPDX-License-Identifier: Apache-2.0

namespace mysql;

import std;
import binary;

struct Cursor {	data: const u8[:], pos: i64, truncated: bool = false }

fn read_bytes(c: Cursor&, n: i64) -> const u8[:] {
    guard !c.truncated && binary::range_ok(c.data, c.pos, n) else {
        c.truncated = true;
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
