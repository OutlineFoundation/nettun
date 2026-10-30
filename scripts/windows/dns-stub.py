#!/usr/bin/env python3
# Copyright 2026 The Outline Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""DNS-over-TCP stub for the Windows VM test (scripts/windows/test.sh).

Spawned by QEMU's `guestfwd=...-cmd:` with the guest connection on stdin/stdout,
like socks-stub.py. It plays the resolver a network hands its machines: every A
question is answered with the address given as the second argument, every other
type with an empty answer, and each name asked is appended to the log file given
as the first argument. TCP only, which is all nettun uses to reach an upstream.
"""

import struct
import sys


def read_exact(inp, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = inp.read(n - len(buf))
        if not chunk:
            return b""
        buf += chunk
    return buf


def parse_question(msg: bytes):
    """The first question's name (dotted, no trailing dot), type, and its end offset."""
    off = 12
    labels = []
    while True:
        n = msg[off]
        off += 1
        if n == 0:
            break
        labels.append(msg[off : off + n].decode("ascii", "replace"))
        off += n
    qtype, _qclass = struct.unpack("!HH", msg[off : off + 4])
    return ".".join(labels), qtype, off + 4


def main() -> None:
    log = open(sys.argv[1], "a", buffering=1)
    sys.stderr = log
    answer = bytes(int(x) for x in sys.argv[2].split("."))
    inp, out = sys.stdin.buffer, sys.stdout.buffer
    while True:
        head = read_exact(inp, 2)
        if len(head) < 2:
            return
        (length,) = struct.unpack("!H", head)
        msg = read_exact(inp, length)
        if len(msg) < length or length < 12:
            return
        name, qtype, qend = parse_question(msg)
        print(f"query {name} type {qtype}", file=log)
        ident = msg[:2]
        question = msg[12:qend]
        records = b""
        if qtype == 1:
            records = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + answer
        reply = (
            ident
            + struct.pack("!HHHHH", 0x8180, 1, 1 if records else 0, 0, 0)
            + question
            + records
        )
        out.write(struct.pack("!H", len(reply)) + reply)
        out.flush()


if __name__ == "__main__":
    main()
