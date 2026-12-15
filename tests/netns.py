# SPDX-License-Identifier: GPL-2.0-only
"""Exercise stock nft/conntrack, not a loaded module. Use make netns."""
import errno
import os
import socket
import subprocess
import sys


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def bind(ip, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((ip, port))
    sock.settimeout(0.5)
    return sock


def main():
    if sys.argv[1:] != ["--isolated"]:
        os.execvp("unshare", ["unshare", "--net", sys.executable, __file__, "--isolated"])
    check(os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"),
          "refusing to run in the initial network namespace")
    check(socket.if_nameindex() == [(1, "lo")], "expected an empty network namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for addr in ("192.0.2.1", "198.51.100.1"):
        subprocess.run(["ip", "addr", "add", addr + "/32", "dev", "lo"], check=True)

    # The first mapping predates the two-slot rotation. Reproduces stale
    # occupancy after a ruleset replacement without flushing conntrack.
    subprocess.run(["nft", "-f", "-"], check=True, input=b"""
table ip lab {
    chain first { ip protocol udp snat to 192.0.2.1:1250; }
    chain next { ip protocol udp snat to 192.0.2.1:1252; }
    chain out {
        type nat hook postrouting priority srcnat; policy accept;
        udp sport 31000 jump first
        udp sport 31001-31002 numgen inc mod 2 vmap { 0 : jump first, 1 : jump next }
        udp sport 31003 jump first
    }
}
""")
    with bind("198.51.100.1", 9100) as receiver, bind("198.51.100.1", 9101) as other:
        def send(sender, target):
            data = str(sender.getsockname()[1]).encode()
            sender.sendto(data, target.getsockname())
            payload, peer = target.recvfrom(256)
            check(payload == data and peer[0] == "192.0.2.1", (payload, peer))
            return peer[1]

        with bind("127.0.0.1", 31000) as established:
            check(send(established, receiver) == 1250, "prefill failed")
            with bind("127.0.0.1", 31001) as collision:
                try:
                    port = send(collision, receiver)
                except (TimeoutError, PermissionError) as exc:
                    check(isinstance(exc, TimeoutError) or exc.errno == errno.EPERM, exc)
                    print(f"Observed: same destination, occupied slot 1250: {exc}")
                else:
                    raise RuntimeError(f"expected a collision, received on {port}")
            with bind("127.0.0.1", 31002) as free:
                check(send(free, receiver) == 1252, "second pool was not usable")
            with bind("127.0.0.1", 31003) as reuse:
                check(send(reuse, other) == 1250, "different destination cannot reuse port")
            check(send(established, receiver) == 1250, "established mapping changed")
    print("PASS: next flow uses 1252; 1250 stays live and works for another destination")


if __name__ == "__main__":
    main()
