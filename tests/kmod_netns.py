#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Isolated netns integration test for a loaded mape_snat kernel module."""
from concurrent.futures import ThreadPoolExecutor
import errno
import json
import os
import pathlib
import socket
import subprocess
import sys

CTL = str(pathlib.Path(__file__).resolve().parent.parent / "tools" / "mape-snat-ctl.py")


def check(cond, msg):
    if not cond:
        raise RuntimeError(msg)


def run_ctl(*args):
    res = subprocess.run([sys.executable, CTL, "--json", *args],
                         capture_output=True, text=True)
    return res


def bind_udp(ip, port=0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((ip, port))
    sock.settimeout(0.5)
    return sock


def send_echo(sender, target, expected_src_ip="192.0.2.1"):
    data = str(sender.getsockname()[1]).encode()
    sender.sendto(data, target.getsockname())
    payload, peer = target.recvfrom(256)
    check(payload == data and peer[0] == expected_src_ip, (payload, peer))
    return peer[1]


def main():
    if sys.argv[1:] != ["--isolated"]:
        os.execvp("unshare", ["unshare", "--net", sys.executable, __file__, "--isolated"])

    check(os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"),
          "refusing to run in initial netns")

    probe = run_ctl("stats")
    if probe.returncode == 2:
        print("SKIP: mape_snat Generic Netlink family is not loaded on this kernel; "
              "run on a disposable test VM/router kernel with mape_snat.ko inserted.")
        return 0
    check(probe.returncode == 0, probe.stderr)

    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "link", "add", "veth-out", "type", "veth", "peer", "name", "veth-wan"], check=True)
    subprocess.run(["ip", "link", "add", "veth-bypass", "type", "veth", "peer", "name", "veth-bp2"], check=True)
    for dev in ("veth-out", "veth-wan", "veth-bypass", "veth-bp2"):
        subprocess.run(["ip", "link", "set", dev, "up"], check=True)
    subprocess.run(["ip", "addr", "add", "192.0.2.1/32", "dev", "veth-out"], check=True)
    subprocess.run(["ip", "addr", "add", "198.51.100.1/24", "dev", "veth-wan"], check=True)
    subprocess.run(["ip", "route", "add", "198.51.100.0/24", "dev", "veth-out", "src", "10.0.0.1"], check=True)
    subprocess.run(["ip", "addr", "add", "203.0.113.1/24", "dev", "veth-bp2"], check=True)
    subprocess.run(["ip", "addr", "add", "10.0.1.1/24", "dev", "veth-bypass"], check=True)

    # 1. Non-MAP-E interface bypass (nftables masquerade stays intact).
    subprocess.run(["nft", "-f", "-"], check=True, input=b"""
table ip test_bypass {
    chain post {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth-bypass" snat to 203.0.113.99
    }
}
""")

    # 2. Install MAP-E policy on veth-out with small multi-block pool & reservation.
    res = run_ctl("set", "--iface", "veth-out", "--ip", "192.0.2.1",
                  "--ports", "1250,1252,2000-2015", "--reserve", "1251")
    check(res.returncode == 0, res.stderr)

    allowed_ports = {1250, 1252, *range(2000, 2016)}
    with bind_udp("198.51.100.1", 9200) as recv, bind_udp("203.0.113.1", 9201) as bp_recv:
        # Non-MAP-E interface passes through to nftables.
        with bind_udp("10.0.1.1") as bp_s:
            p = send_echo(bp_s, bp_recv, expected_src_ip="203.0.113.99")
            check(p > 0, p)

        # 16 concurrent UDP flows to same destination: zero drops, all legal ports.
        def flow_worker(_):
            with bind_udp("10.0.0.1") as s:
                return send_echo(s, recv)

        with ThreadPoolExecutor(max_workers=16) as pool:
            used = list(pool.map(flow_worker, range(16)))
        check(len(set(used)) == 16 and set(used).issubset(allowed_ports), used)

        # Atomic replacement: tighten to 2 ports, keep 1 reserved -> exhausts cleanly without leak.
        res = run_ctl("set", "--iface", "veth-out", "--ip", "192.0.2.1",
                      "--ports", "1250-1252", "--reserve", "1251", "--budget", "4")
        check(res.returncode == 0, res.stderr)

        with bind_udp("10.0.0.1") as s1, bind_udp("10.0.0.1") as s2, bind_udp("10.0.0.1") as s3:
            p1 = send_echo(s1, recv)
            p2 = send_echo(s2, recv)
            check({p1, p2} == {1250, 1252}, (p1, p2))
            try:
                leak = send_echo(s3, recv)
            except (TimeoutError, PermissionError) as exc:
                check(isinstance(exc, TimeoutError) or exc.errno == errno.EPERM, exc)
            else:
                raise RuntimeError(f"exhaustion leaked port {leak}")

    stats = json.loads(run_ctl("stats").stdout)
    check(stats["selected"] >= 18 and stats["exhausted"] >= 1, stats)
    check(run_ctl("del", "--iface", "veth-out").returncode == 0, "del failed")
    print(f"PASS: kmod netns suite ({stats})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
