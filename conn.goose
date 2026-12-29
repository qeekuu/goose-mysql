// SPDX-License-Identifier: Apache-2.0

namespace mysql;

import std;
import .wire;

struct Greeting {
    protocol: u64,
    version: const u8[:],
    id: u64,
    salt_a: const u8[:],
    caps: u64,
    salt_b: const u8[:],
    plugin: const u8[:],
}

fn read_greeting(c: Cursor&) -> Greeting {
    let protocol = c.read_uint(1);
    let version = c.read_cstring();
    let id = c.read_uint(4);
    let salt_a = c.read_bytes(8);
    c.read_bytes(1);                // always 0
    let caps_low = c.read_uint(2);
    c.read_bytes(3);                // character set, status
    let caps_high = c.read_uint(2);
    c.read_bytes(11);               // salt length, reserved
    let salt_b = c.read_bytes(12);
    c.read_bytes(1);                // end of the salt
    let plugin = c.read_cstring();

    return Greeting {
        protocol: protocol,
        version: version,
        id: id,
        salt_a: salt_a,
        caps: caps_low | caps_high << 16,
        salt_b: salt_b,
        plugin: plugin,
    };
}

struct ServerError {
    code: u64,
    state: const u8[:],
    message: const u8[:],
}

fn read_error(c: Cursor&) -> ServerError {
    c.read_bytes(1);                // always 0xff
    let code = c.read_uint(2);
    let text = c.read_rest();

    // '#' and 5 characters of SQLSTATE, missing before the login
    if text.len >= 6 && text[0] == '#' {
        return ServerError { code: code, state: text[1..6], message: text[6..] };
    }
    return ServerError { code: code, state: text[..0], message: text };
}

enum First { Hello, Error, Unknown }

fn first_packet(body: const u8[:]) -> First {
    if body.len == 0 { return First.Unknown; }
    return match body[0] {
        0x0a => First.Hello,
        0xff => First.Error,
        _ => First.Unknown,
    };
}
