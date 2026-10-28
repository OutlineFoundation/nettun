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

"""SOCKS5 stub for the Windows VM test (scripts/windows/test.sh).

QEMU's `guestfwd=...-cmd:` spawns one process per guest connection with the
connection on stdin/stdout. This handles one SOCKS5 CONNECT, appends the requested
destination to the log file given as the only argument, and then answers whatever
arrives as an HTTP server with `nettun-ok <dst>:<port>`. A connection that does not
start with a SOCKS5 greeting is answered as plain HTTP with `nettun-ok direct`, for
transports that dial the destination themselves. Nothing is dialled: a successful
probe from the VM proves the request went through the tunnel, the relay, and the
protected socket to the proxy.
"""

import socket
import struct
import sys


def main() -> None:
    log = open(sys.argv[1], "a", buffering=1)
    sys.stderr = log  # stderr is the guest connection too; keep tracebacks out of it
    inp, out = sys.stdin.buffer, sys.stdout.buffer

    def read(n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = inp.read(n - len(buf))
            if not chunk:
                raise EOFError
            buf += chunk
        return buf

    first = read(1)
    if first != b"\x05":
        log.write("direct connection\n")
        return http_reply(inp, out, first, b"nettun-ok direct\n")
    nmethods = read(1)[0]
    read(nmethods)
    out.write(b"\x05\x00")
    out.flush()

    _ver, cmd, _rsv, atyp = read(4)
    if atyp == 1:
        dst = socket.inet_ntoa(read(4))
    elif atyp == 4:
        dst = "[" + socket.inet_ntop(socket.AF_INET6, read(16)) + "]"
    elif atyp == 3:
        dst = read(read(1)[0]).decode()
    else:
        out.write(b"\x05\x08\x00\x01" + b"\0" * 6)
        return
    (port,) = struct.unpack("!H", read(2))
    if cmd != 1:
        # UDP ASSOCIATE for the VM's DNS and discovery chatter; not worth a log line.
        out.write(b"\x05\x07\x00\x01" + b"\0" * 6)
        return
    log.write(f"connect {dst}:{port}\n")
    out.write(b"\x05\x00\x00\x01" + b"\0" * 6)
    out.flush()

    http_reply(inp, out, b"", f"nettun-ok {dst}:{port}\n".encode())


def http_reply(inp, out, req: bytes, body: bytes) -> None:
    while b"\r\n\r\n" not in req:
        chunk = inp.read1(4096)
        if not chunk:
            return
        req += chunk
    out.write(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\nConnection: close\r\n\r\n"
        + body
    )
    out.flush()


if __name__ == "__main__":
    try:
        main()
    except EOFError:
        pass
