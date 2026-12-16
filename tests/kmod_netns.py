#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""3-namespace (lan -> router -> wan) live kernel test for mape_snat.ko."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import pathlib
import socket
import struct
import subprocess
import sys
import threading
import time

CTL_BIN = os.environ.get("MAPE_SNAT_CTL")
CTL = str(pathlib.Path(__file__).resolve().parent.parent / "tools" / "mape-snat-ctl.py")


def ctl_argv(*args):
    base = [CTL_BIN] if CTL_BIN else [sys.executable, CTL]
    return [*base, "--json", *args]


def check(cond, msg):
    if not cond:
        raise RuntimeError(msg)


def run_cmd(cmd, *, input_bytes=None, check_rc=True):
    return subprocess.run(cmd, input=input_bytes, capture_output=True, check=check_rc)


def netns_exec(ns, cmd, *, input_bytes=None, check_rc=True):
    return run_cmd(["ip", "netns", "exec", ns, *cmd],
                   input_bytes=input_bytes, check_rc=check_rc)


def run_ctl(ns, *args):
    res = netns_exec(ns, ctl_argv(*args), check_rc=False)
    return res.returncode, res.stdout.decode(), res.stderr.decode()


WAN_SERVER = r'''
import json, selectors, socket, struct, sys

def checksum(data):
    if len(data) % 2:
        data += b"\0"
    acc = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while acc >> 16:
        acc = (acc & 0xffff) + (acc >> 16)
    return (~acc) & 0xffff

sel = selectors.DefaultSelector()
sockets = []

tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tcp_srv.bind(("198.51.100.1", 9200))
tcp_srv.listen(64)
tcp_srv.setblocking(False)
sel.register(tcp_srv, selectors.EVENT_READ, ("tcp_accept", None))
sockets.append(tcp_srv)

for ip, port in [
    ("198.51.100.1", 9200),
    ("198.51.100.1", 9201),
    ("198.51.100.1", 9202),
    ("198.51.100.1", 9203),
    ("198.51.100.1", 9204),
    ("203.0.113.1", 9201),
]:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.IPPROTO_IP, socket.IP_PKTINFO, 1)
    u.bind((ip, port))
    u.setblocking(False)
    sel.register(u, selectors.EVENT_READ, ("udp", (ip, port)))
    sockets.append(u)

icmp_raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
icmp_raw.setsockopt(socket.IPPROTO_IP, socket.IP_PKTINFO, 1)
icmp_raw.setblocking(False)
sel.register(icmp_raw, selectors.EVENT_READ, ("icmp", None))
sockets.append(icmp_raw)

print("READY", flush=True)
while True:
    for key, _ in sel.select():
        kind, meta = key.data
        s = key.fileobj
        if kind == "tcp_accept":
            conn, peer = s.accept()
            conn.setblocking(False)
            conn.sendall(f"{peer[0]}:{peer[1]}\n".encode())
            sel.register(conn, selectors.EVENT_READ, ("tcp_conn", peer))
        elif kind == "tcp_conn":
            data = s.recv(1024)
            if not data:
                sel.unregister(s)
                s.close()
            else:
                s.sendall(f"{meta[0]}:{meta[1]}:{data.decode(errors='replace')}".encode())
        elif kind == "udp":
            data, ancdata, _, peer = s.recvmsg(2048, 256)
            reply = f"{peer[0]}:{peer[1]}:{data.decode(errors='replace')}".encode()
            s.sendmsg([reply], ancdata, 0, peer)
        elif kind == "icmp":
            pkt, ancdata, _, peer = s.recvmsg(2048, 256)
            ihl = (pkt[0] & 0x0f) * 4
            src_ip = socket.inet_ntoa(pkt[12:16])
            icmp_pkt = pkt[ihl:]
            if len(icmp_pkt) < 8 or icmp_pkt[0] != 8:
                continue
            _, _, _, ident, seq = struct.unpack("!BBHHH", icmp_pkt[:8])
            print(json.dumps({"icmp": {"src_ip": src_ip, "id": ident, "seq": seq}}), flush=True)
            reply = struct.pack("!BBHHH", 0, 0, 0, ident, seq) + icmp_pkt[8:]
            reply = reply[:2] + struct.pack("!H", checksum(reply)) + reply[4:]
            s.sendmsg([reply], ancdata, 0, (src_ip, 0))
'''

LAN_WORKER = r'''
from concurrent.futures import ThreadPoolExecutor
import errno, json, socket, struct, sys, threading, time

def checksum(data):
    if len(data) % 2:
        data += b"\0"
    acc = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while acc >> 16:
        acc = (acc & 0xffff) + (acc >> 16)
    return (~acc) & 0xffff

open_tcp = []

def recv_line(sock):
    buf = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            raise EOFError("unexpected EOF")
        if ch == b"\n":
            return buf.decode()
        buf.extend(ch)

for line in sys.stdin:
    req = json.loads(line)
    op = req["op"]
    if op == "tcp_open":
        n, host, port = req["n"], req["host"], req["port"]
        bar = threading.Barrier(n)
        def worker(i):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2.0)
            bar.wait()
            s.connect((host, port))
            peer_info = recv_line(s)
            ip_str, p_str = peer_info.split(":")
            return s, [ip_str, int(p_str)]
        with ThreadPoolExecutor(max_workers=n) as pool:
            results = list(pool.map(worker, range(n)))
        for s, _ in results:
            open_tcp.append(s)
        print(json.dumps([r[1] for r in results]), flush=True)
    elif op == "tcp_ping":
        idx = req["idx"]
        s = open_tcp[idx]
        s.sendall(b"keepalive\n")
        resp = recv_line(s).strip()
        ip_str, p_str, msg = resp.split(":", 2)
        print(json.dumps({"ip": ip_str, "port": int(p_str), "msg": msg}), flush=True)
    elif op == "tcp_close_all":
        for s in open_tcp:
            s.close()
        open_tcp.clear()
        print(json.dumps({"closed": True}), flush=True)
    elif op == "udp_burst":
        n, host, port, timeout = req["n"], req["host"], req["port"], req.get("timeout", 0.6)
        bar = threading.Barrier(n)
        def uwork(i):
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.settimeout(timeout)
            try:
                if "source" in req:
                    u.bind(("", req["source"] + i))
                bar.wait()
                u.sendto(f"u{i}".encode(), (host, port))
                data, _ = u.recvfrom(512)
                ip_str, p_str, msg = data.decode().split(":", 2)
                return {"ok": True, "ip": ip_str, "port": int(p_str), "msg": msg}
            except TimeoutError:
                return {"ok": False, "err": "TIMEOUT"}
            except PermissionError as exc:
                return {"ok": False, "err": f"EPERM:{exc.errno}"}
            finally:
                u.close()
        with ThreadPoolExecutor(max_workers=n) as pool:
            out = list(pool.map(uwork, range(n)))
        print(json.dumps(out), flush=True)
    elif op == "icmp_echo":
        host, ids = req["host"], req["ids"]
        raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        raw.settimeout(1.0)
        got = []
        try:
            for seq, ident in enumerate(ids, 1):
                pkt = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + f"ping-{ident}".encode()
                pkt = pkt[:2] + struct.pack("!H", checksum(pkt)) + pkt[4:]
                raw.sendto(pkt, (host, 0))
                deadline = time.monotonic() + 1.0
                while time.monotonic() < deadline:
                    rx, _ = raw.recvfrom(2048)
                    ihl = (rx[0] & 0x0f) * 4
                    icmp_rx = rx[ihl:]
                    if len(icmp_rx) >= 8 and icmp_rx[0] == 0:
                        _, _, _, rid, rseq = struct.unpack("!BBHHH", icmp_rx[:8])
                        if rid == ident and rseq == seq:
                            got.append(rid)
                            break
        finally:
            raw.close()
        print(json.dumps(got), flush=True)
    elif op == "quit":
        print(json.dumps({"quit": True}), flush=True)
        break
'''


DUMP_PROBE = r'''
import importlib.util, json, struct, subprocess, sys

spec = importlib.util.spec_from_file_location("ctl", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
mutate = json.loads(sys.argv[2])

fid = m.GenlClient().get_family_id()
# A fresh socket: an earlier large recv would grow the first batch to 32 KiB.
c = m.GenlClient()
seq = 1
genl = struct.pack("=BBH", m.MAPE_CMD_GET_POLICY, m.MAPE_SNAT_GENL_VERSION, 0)
c.sock.sendall(struct.pack("=IHHII", 20, fid, m.NLM_F_REQUEST | m.NLM_F_DUMP,
                           seq, c.pid) + genl)
names, intr, done, first = [], False, False, True
while not done:
    data = c.sock.recv(65536)
    pos = 0
    while pos + 16 <= len(data):
        ln, typ, flags, s, _ = struct.unpack_from("=IHHII", data, pos)
        body = data[pos + 16:pos + ln]
        pos += m.nla_align(ln)
        if s != seq:
            continue
        intr |= bool(flags & m.NLM_F_DUMP_INTR)
        if typ in (m.NLMSG_DONE, m.NLMSG_ERROR):
            done = True
            break
        name = m.parse_nlas(body[4:]).get(m.MAPE_ATTR_IFNAME, b"")
        names.append(name.rstrip(b"\0").decode())
    # The first batch (~4 KiB) is built at sendmsg; later batches and DONE
    # are built on recv, so a change here lands mid-dump.
    if first and mutate:
        subprocess.run(mutate, check=True, capture_output=True)
    first = False
print(json.dumps({"count": len(names), "unique": len(set(names)), "intr": intr}))
'''


def main():
    if sys.argv[1:] != ["--isolated"]:
        probe = subprocess.run(ctl_argv("stats"),
                               capture_output=True, text=True)
        if probe.returncode == 2:
            print("SKIP: mape_snat Generic Netlink family is not loaded on this kernel; "
                  "run on a disposable test VM/router kernel with mape_snat.ko inserted.")
            return 0
        os.execvp("unshare", ["unshare", "--net", "--mount", sys.executable, __file__, "--isolated"])

    check(os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"),
          "refusing to run in initial netns")

    os.makedirs("/run/netns", exist_ok=True)
    run_cmd(["mount", "-t", "tmpfs", "tmpfs", "/run/netns"])

    namespaces = ("ns_lan", "ns_router", "ns_wan")
    wan_proc = None
    lan_proc = None
    try:
        for ns in namespaces:
            run_cmd(["ip", "netns", "add", ns])
            netns_exec(ns, ["ip", "link", "set", "lo", "up"])

        # Wire ns_lan <-> ns_router <-> ns_wan.
        netns_exec("ns_router", ["ip", "link", "add", "veth-r-lan", "type", "veth", "peer", "name", "veth-lan"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-lan", "netns", "ns_lan"])
        netns_exec("ns_router", ["ip", "link", "add", "veth-mape", "type", "veth", "peer", "name", "veth-w-mape"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-w-mape", "netns", "ns_wan"])
        netns_exec("ns_router", ["ip", "link", "add", "veth-bypass", "type", "veth", "peer", "name", "veth-w-bp"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-w-bp", "netns", "ns_wan"])

        netns_exec("ns_lan", ["ip", "addr", "add", "10.0.0.2/24", "dev", "veth-lan"])
        netns_exec("ns_lan", ["ip", "link", "set", "veth-lan", "up"])
        netns_exec("ns_lan", ["ip", "route", "add", "default", "via", "10.0.0.1"])

        netns_exec("ns_router", ["ip", "addr", "add", "10.0.0.1/24", "dev", "veth-r-lan"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-r-lan", "up"])
        netns_exec("ns_router", ["ip", "addr", "add", "100.64.0.2/24", "dev", "veth-mape"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-mape", "up"])
        netns_exec("ns_router", ["ip", "addr", "add", "100.64.1.2/24", "dev", "veth-bypass"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-bypass", "up"])
        netns_exec("ns_router", ["ip", "route", "add", "198.51.100.0/24", "via", "100.64.0.1", "dev", "veth-mape"])
        netns_exec("ns_router", ["ip", "route", "add", "203.0.113.0/24", "via", "100.64.1.1", "dev", "veth-bypass"])
        netns_exec("ns_router", ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])

        netns_exec("ns_wan", ["ip", "addr", "add", "100.64.0.1/24", "dev", "veth-w-mape"])
        netns_exec("ns_wan", ["ip", "link", "set", "veth-w-mape", "up"])
        netns_exec("ns_wan", ["ip", "addr", "add", "100.64.1.1/24", "dev", "veth-w-bp"])
        netns_exec("ns_wan", ["ip", "link", "set", "veth-w-bp", "up"])
        netns_exec("ns_wan", ["ip", "addr", "add", "198.51.100.1/32", "dev", "lo"])
        netns_exec("ns_wan", ["ip", "addr", "add", "203.0.113.1/32", "dev", "lo"])
        netns_exec("ns_wan", ["ip", "route", "add", "192.0.2.0/24", "via", "100.64.0.2", "dev", "veth-w-mape"])
        netns_exec("ns_wan", ["ip", "route", "add", "203.0.113.99/32", "via", "100.64.1.2", "dev", "veth-w-bp"])
        netns_exec("ns_wan", ["sysctl", "-q", "-w", "net.ipv4.icmp_echo_ignore_all=1"])

        # fw4-equivalent nftables table: trap IP on veth-mape (must be preempted),
        # normal SNAT on veth-bypass (must pass through untouched).
        netns_exec("ns_router", ["nft", "-f", "-"], input_bytes=b"""
table ip fw4_sim {
    chain srcnat {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth-mape" snat to 192.0.2.254
        oifname "veth-bypass" snat to 203.0.113.99
    }
}
""")

        wan_proc = subprocess.Popen(
            ["ip", "netns", "exec", "ns_wan", sys.executable, "-u", "-c", WAN_SERVER],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        check(wan_proc.stdout.readline().strip() == "READY", "WAN server failed to start")

        lan_proc = subprocess.Popen(
            ["ip", "netns", "exec", "ns_lan", sys.executable, "-u", "-c", LAN_WORKER],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )

        def lan_call(payload):
            lan_proc.stdin.write(json.dumps(payload) + "\n")
            lan_proc.stdin.flush()
            return json.loads(lan_proc.stdout.readline())

        def read_stats():
            rc, out, err = run_ctl("ns_router", "stats")
            check(rc == 0, err)
            return json.loads(out)

        def wait_unhook():
            deadline = time.monotonic() + 3
            while read_stats()["hook_registered"]:
                check(time.monotonic() < deadline, "idle NAT hook still registered")
                time.sleep(0.02)

        # Both Netlink encodings must round-trip the effective port set.
        for spec, reserve, expected, count in (
                ("1-32765", "", "1-32765", 32765),
                ("1-32766", "", "1-32766", 32766),
                ("1-65535", "2-7,32768", "1,8-32767,32769-65535", 65528),
                ("1-65535", "", "1-65535", 65535)):
            key = ("--ifname", "test-wide")
            rc, _, err = run_ctl("ns_router", "set", *key, "--ip", "192.0.2.1",
                                 "--ports", spec, "--reserve", reserve)
            check(rc == 0, err)
            rc, out, err = run_ctl("ns_router", "get", *key, "--show-ports")
            check(rc == 0, err)
            detail = json.loads(out)
            check(detail["port_ranges"] == expected and detail["port_count"] == count, detail)
            check(detail["budget"] == 1024, detail)
        rc, out, err = run_ctl("ns_router", "get")
        check(rc == 0 and "port_ranges" not in json.loads(out)[0], (out, err))
        rc, _, err = run_ctl("ns_router", "del", "--ifname", "test-wide")
        check(rc == 0, err)

        for bad in (["--ifname", "bad:name"], ["--ifname", ".", "--budget", "1"],
                    ["--ifname", "valid", "--budget", "-1"],
                    ["--ifname", "valid", "--budget", "4294967296"]):
            rc, _, err = run_ctl("ns_router", "set", "--ip", "192.0.2.1", "--ports", "1234", *bad)
            check(rc != 0 and "Traceback" not in err, (bad, err))

        # Policy dump spans several batches; a change between them must set
        # NLM_F_DUMP_INTR so clients discard the skipped/repeated listing.
        dump_names = [f"dump{i:03d}" for i in range(120)]
        for name in dump_names:
            rc, _, err = run_ctl("ns_router", "set", "--ifname", name,
                                 "--ip", "192.0.2.1", "--ports", "1234")
            check(rc == 0, err)

        def dump_probe(mutate):
            res = netns_exec("ns_router", [sys.executable, "-c", DUMP_PROBE, CTL,
                                           json.dumps(mutate)])
            return json.loads(res.stdout)

        quiet = dump_probe([])
        check(quiet == {"count": 120, "unique": 120, "intr": False}, quiet)
        racy = dump_probe(ctl_argv("set", "--ifname", "dump120",
                                   "--ip", "192.0.2.1", "--ports", "1234"))
        check(racy["intr"], racy)
        dump_names.append("dump120")
        rc, out, err = run_ctl("ns_router", "get")
        check(rc == 0, err)
        listed = [p.get("ifname") for p in json.loads(out)]
        check(sorted(listed) == dump_names, listed)
        for name in dump_names:
            rc, _, err = run_ctl("ns_router", "del", "--ifname", name)
            check(rc == 0, err)
        wait_unhook()

        rc, out, err = run_ctl("ns_router", "set", "--iface", "veth-mape",
                               "--ip", "192.0.2.1", "--ports", "1250,1252,2000-2031",
                               "--reserve", "1251")
        check(rc == 0, err)
        allowed_pool = {1250, 1252, *range(2000, 2032)}

        # 1. Bypass interface passes through untouched to nftables.
        bp = lan_call({"op": "udp_burst", "n": 1, "host": "203.0.113.1", "port": 9201})[0]
        check(bp["ok"] and bp["ip"] == "203.0.113.99", bp)

        # 2. 32-way concurrent UDP storm on veth-mape.
        udp32 = lan_call({"op": "udp_burst", "n": 32, "host": "198.51.100.1", "port": 9201})
        check(all(r["ok"] and r["ip"] == "192.0.2.1" for r in udp32),
              (udp32, run_ctl("ns_router", "stats")))
        udp_ports = [r["port"] for r in udp32]
        check(len(set(udp_ports)) == 32 and set(udp_ports).issubset(allowed_pool), udp_ports)

        # 3. 16-way concurrent TCP connections; keep open across hot policy replacement.
        tcp16 = lan_call({"op": "tcp_open", "n": 16, "host": "198.51.100.1", "port": 9200})
        check(all(ip == "192.0.2.1" for ip, _ in tcp16), tcp16)
        tcp_ports = [p for _, p in tcp16]
        check(len(set(tcp_ports)) == 16 and set(tcp_ports).issubset(allowed_pool), tcp16)

        # 4. ICMP Echo end-to-end with raw WAN ID verification.
        orig_ids = [1111, 2222, 3333, 4444]
        replies = lan_call({"op": "icmp_echo", "host": "198.51.100.1", "ids": orig_ids})
        check(replies == orig_ids, (replies, orig_ids))
        icmp_seen = [json.loads(wan_proc.stdout.readline())["icmp"] for _ in orig_ids]
        check(all(ev["src_ip"] == "192.0.2.1" and ev["id"] in allowed_pool for ev in icmp_seen), icmp_seen)

        # 5. Atomic hot policy replacement -> tighten to 2 ports {1250, 1252} (1251 reserved).
        rc, _, err = run_ctl("ns_router", "set", "--iface", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "1250-1252",
                             "--reserve", "1251", "--budget", "4")
        check(rc == 0, err)

        # Established TCP connections must keep their original mapped tuples!
        ping = lan_call({"op": "tcp_ping", "idx": 0})
        check(ping["ip"] == "192.0.2.1" and ping["port"] == tcp_ports[0] and ping["msg"] == "keepalive", ping)
        lan_call({"op": "tcp_close_all"})

        # 6. Cross-block failover, exhaustion drop (no leak to 1251 or 192.0.2.254), endpoint reuse.
        f1 = lan_call({"op": "udp_burst", "n": 1, "host": "198.51.100.1", "port": 9202})[0]
        f2 = lan_call({"op": "udp_burst", "n": 1, "host": "198.51.100.1", "port": 9202})[0]
        check(f1["ok"] and f2["ok"] and f1["ip"] == "192.0.2.1" and f2["ip"] == "192.0.2.1", (f1, f2))
        check({f1["port"], f2["port"]} == {1250, 1252}, (f1, f2))

        f3 = lan_call({"op": "udp_burst", "n": 1, "host": "198.51.100.1", "port": 9202, "timeout": 0.25})[0]
        check(not f3["ok"], f"expected exhaustion drop, got {f3}")

        f4 = lan_call({"op": "udp_burst", "n": 1, "host": "198.51.100.1", "port": 9203})[0]
        check(f4["ok"] and f4["ip"] == "192.0.2.1" and f4["port"] in {1250, 1252}, f4)

        # 7. GET single & dump + NETDEV_UNREGISTER cleanup + reaper drain.
        rc, out, err = run_ctl("ns_router", "get", "--iface", "veth-mape", "--show-ports")
        check(rc == 0, err)
        pol = json.loads(out)
        check(pol["public_ip"] == "192.0.2.1" and pol["port_count"] == 2 and pol["budget"] == 2, pol)
        check(pol["port_ranges"] == "1250,1252", pol)

        rc, out, err = run_ctl("ns_router", "get")
        check(rc == 0 and len(json.loads(out)) == 1, (rc, out, err))

        netns_exec("ns_router", ["ip", "link", "del", "veth-mape"])
        rc, out, err = run_ctl("ns_router", "get")
        check(rc == 0 and json.loads(out) == [], (rc, out, err))
        wait_unhook()

        # 8. --ifname policy: install BEFORE netdev exists & survive recreation.
        rc, out, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                               "--ip", "192.0.2.1", "--ports", "3000-3002",
                               "--reserve", "3002")
        check(rc == 0, err)
        rc, out, err = run_ctl("ns_router", "get", "--ifname", "veth-mape")
        check(rc == 0, err)
        pol_name = json.loads(out)
        check(pol_name.get("ifname") == "veth-mape" and pol_name["port_count"] == 2, pol_name)

        def setup_mape_link():
            netns_exec("ns_router", ["ip", "link", "add", "veth-mape", "type", "veth", "peer", "name", "veth-w-mape"])
            netns_exec("ns_router", ["ip", "link", "set", "veth-w-mape", "netns", "ns_wan"])
            netns_exec("ns_router", ["ip", "addr", "add", "100.64.0.2/24", "dev", "veth-mape"])
            netns_exec("ns_router", ["ip", "link", "set", "veth-mape", "up"])
            netns_exec("ns_router", ["ip", "route", "add", "198.51.100.0/24", "via", "100.64.0.1", "dev", "veth-mape"])
            netns_exec("ns_wan", ["ip", "addr", "add", "100.64.0.1/24", "dev", "veth-w-mape"])
            netns_exec("ns_wan", ["ip", "link", "set", "veth-w-mape", "up"])
            netns_exec("ns_wan", ["ip", "route", "replace", "192.0.2.0/24", "via", "100.64.0.2", "dev", "veth-w-mape"])

        setup_mape_link()
        u1 = lan_call({"op": "udp_burst", "n": 1, "host": "198.51.100.1", "port": 9201})[0]
        check(u1["ok"] and u1["ip"] == "192.0.2.1" and u1["port"] in {3000, 3001}, u1)

        # Delete and recreate with a new ifindex: ifname policy must persist and match.
        netns_exec("ns_router", ["ip", "link", "del", "veth-mape"])
        rc, out, err = run_ctl("ns_router", "get", "--ifname", "veth-mape")
        check(rc == 0 and json.loads(out).get("ifname") == "veth-mape", (rc, out, err))

        setup_mape_link()
        u2 = lan_call({"op": "udp_burst", "n": 1, "host": "198.51.100.1", "port": 9201})[0]
        check(u2["ok"] and u2["ip"] == "192.0.2.1" and u2["port"] in {3000, 3001}, u2)

        rc, out, err = run_ctl("ns_router", "del", "--ifname", "veth-mape")
        check(rc == 0, err)
        rc, out, err = run_ctl("ns_router", "get")
        check(rc == 0 and json.loads(out) == [], (rc, out, err))

        # 9. Fill 64 ports. On replacement the ticket is 64; the final hybrid
        # offset for 65 entries is 27 (stride 38), so slot 26 is probed last.
        wait_unhook()
        policy = ("set", "--iface", "veth-mape", "--ip", "192.0.2.1", "--ports", "4000-4064")
        rc, _, err = run_ctl("ns_router", *policy, "--reserve", "4026")
        check(rc == 0, err)
        udp = {"op": "udp_burst", "host": "198.51.100.1", "port": 9204, "timeout": 2}
        filled = lan_call(dict(udp, n=64, source=15000))
        check({r["port"] for r in filled if r["ok"]} == set(range(4000, 4065)) - {4026}, filled)
        before = read_stats()
        rc, _, err = run_ctl("ns_router", *policy)
        check(rc == 0, err)
        rescued = lan_call(dict(udp, n=1, source=15100))[0]
        check(rescued["ok"] and rescued["port"] == 4026, rescued)
        resumed = read_stats()
        check(resumed["extended"] == before["extended"] + 1, resumed)

        rc, _, err = run_ctl("ns_router", *policy, "--budget", "64")
        check(rc == 0, err)
        check(not lan_call(dict(udp, n=1, source=15101, timeout=0.25))[0]["ok"], "expected budget drop")
        after = read_stats()
        check(after["extended"] == before["extended"] + 1 and
              after["budget_miss"] == before["budget_miss"] + 1, after)

        # Compete with an ifindex replacement. Either SET result is valid;
        # the removed device must never leave a policy or hook behind.
        with ThreadPoolExecutor(max_workers=1) as pool:
            setter = pool.submit(run_ctl, "ns_router", *policy)
            netns_exec("ns_router", ["ip", "link", "del", "veth-mape"])
            setter.result()
        rc, out, err = run_ctl("ns_router", "get")
        check(rc == 0 and json.loads(out) == [], (rc, out, err))
        wait_unhook()
        time.sleep(0.8)
        stats = read_stats()
        check(stats["selected"] >= 57 and stats["icmp_mapped"] >= 4, stats)
        check(stats["exhausted"] >= 1, stats)
        check(stats["active_claims"] == 0 and stats["claims_reaped"] >= 1, stats)

        lan_call({"op": "quit"})
        print(f"PASS: 3-netns live data-plane suite ({stats})")
        return 0
    finally:
        if lan_proc is not None:
            lan_proc.kill()
            lan_proc.wait()
        if wan_proc is not None:
            wan_proc.kill()
            wan_proc.wait()
        for ns in namespaces:
            run_cmd(["ip", "netns", "del", ns], check_rc=False)
        run_cmd(["umount", "/run/netns"], check_rc=False)


if __name__ == "__main__":
    raise SystemExit(main())
