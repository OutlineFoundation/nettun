"""Local discovery for the VM test: one group or broadcast address.

  discovery respond GROUP PORT IFADDR  answer every datagram to its sender
  discovery ask DEST PORT              send one from port 50000, print sender
  discovery listen GROUP PORT          join where the kernel chooses, print one
  discovery shout GROUP PORT IFADDR    send one out of the interface of IFADDR

`ask` and `listen` name no interface on purpose: that is the application the
routing rules decide for.
"""

import socket
import sys


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    return s


def join(s, group, ifaddr):
    mreq = socket.inet_aton(group) + socket.inet_aton(ifaddr)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)


def main():
    mode, dest, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    s = udp()
    if mode == "respond":
        s.bind(("", port))
        join(s, dest, sys.argv[4])
        while True:
            _, sender = s.recvfrom(1500)
            s.sendto(b"here", sender)
    elif mode == "ask":
        s.bind(("", 50000))
        s.settimeout(5)
        s.sendto(b"anyone?", (dest, port))
        _, sender = s.recvfrom(1500)
        print(sender[0])
    elif mode == "listen":
        s.bind(("", port))
        join(s, dest, "0.0.0.0")
        s.settimeout(30)
        data, sender = s.recvfrom(1500)
        print(sender[0], data.decode())
    elif mode == "shout":
        out = socket.inet_aton(sys.argv[4])
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, out)
        s.sendto(b"announce", (dest, port))
    else:
        sys.exit(__doc__)


main()
