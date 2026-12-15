#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Zero-dependency Generic Netlink client for the mape_snat kernel module."""
import argparse
import json
import os
import socket
import struct
import sys

NETLINK_GENERIC = 16
NLM_F_REQUEST = 0x01
NLM_F_MULTI = 0x02
NLM_F_ACK = 0x04
NLM_F_DUMP = 0x300

NLMSG_ERROR = 2
NLMSG_DONE = 3

GENL_ID_CTRL = 0x10
CTRL_CMD_GETFAMILY = 3
CTRL_ATTR_FAMILY_ID = 1
CTRL_ATTR_FAMILY_NAME = 2

MAPE_SNAT_GENL_NAME = "mape_snat"
MAPE_SNAT_GENL_VERSION = 1

MAPE_CMD_SET_POLICY = 1
MAPE_CMD_DEL_POLICY = 2
MAPE_CMD_GET_POLICY = 3
MAPE_CMD_GET_STATS = 4

MAPE_ATTR_PAD = 1
MAPE_ATTR_IFINDEX = 2
MAPE_ATTR_PUBLIC_IP = 3
MAPE_ATTR_PORTS = 4
MAPE_ATTR_BUDGET = 5
MAPE_ATTR_PORT_COUNT = 6
MAPE_ATTR_STRIDE = 7
MAPE_ATTR_STAT_SELECTED = 8
MAPE_ATTR_STAT_PENDING_HITS = 9
MAPE_ATTR_STAT_RECHECK_HITS = 10
MAPE_ATTR_STAT_EXHAUSTED = 11
MAPE_ATTR_STAT_BUDGET_MISS = 12
MAPE_ATTR_STAT_CLAIM_OVERFLOW = 13
MAPE_ATTR_STAT_CLAIMS_REAPED = 14
MAPE_ATTR_STAT_NAT_FAIL = 15
MAPE_ATTR_STAT_ICMP_MAPPED = 16
MAPE_ATTR_STAT_ACTIVE_CLAIMS = 17

STAT_NAMES = {
    MAPE_ATTR_STAT_SELECTED: "selected",
    MAPE_ATTR_STAT_PENDING_HITS: "pending_hits",
    MAPE_ATTR_STAT_RECHECK_HITS: "recheck_hits",
    MAPE_ATTR_STAT_EXHAUSTED: "exhausted",
    MAPE_ATTR_STAT_BUDGET_MISS: "budget_miss",
    MAPE_ATTR_STAT_CLAIM_OVERFLOW: "claim_overflow",
    MAPE_ATTR_STAT_CLAIMS_REAPED: "claims_reaped",
    MAPE_ATTR_STAT_NAT_FAIL: "nat_fail",
    MAPE_ATTR_STAT_ICMP_MAPPED: "icmp_mapped",
    MAPE_ATTR_STAT_ACTIVE_CLAIMS: "active_claims",
}


def nla_align(length: int) -> int:
    return (length + 3) & ~3


def pack_nla(attr_type: int, payload: bytes) -> bytes:
    nla_len = 4 + len(payload)
    padded = nla_align(nla_len)
    return struct.pack("=HH", nla_len, attr_type) + payload + b"\x00" * (padded - nla_len)


def parse_nlas(buf: bytes) -> dict[int, bytes]:
    attrs: dict[int, bytes] = {}
    pos = 0
    while pos + 4 <= len(buf):
        nla_len, nla_type = struct.unpack_from("=HH", buf, pos)
        if nla_len < 4 or pos + nla_len > len(buf):
            break
        attrs[nla_type & 0x3FFF] = buf[pos + 4:pos + nla_len]
        pos += nla_align(nla_len)
    return attrs


class GenlClient:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC)
        self.sock.bind((0, 0))
        self.pid = self.sock.getsockname()[0]
        self.seq = 0

    def close(self) -> None:
        self.sock.close()

    def __enter__(self) -> "GenlClient":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def request(self, nl_type: int, flags: int, cmd: int, version: int,
                attrs: list[tuple[int, bytes]]) -> list[tuple[int, dict[int, bytes]]]:
        self.seq += 1
        seq = self.seq
        payload = b"".join(pack_nla(t, p) for t, p in attrs)
        genlhdr = struct.pack("=BBH", cmd, version, 0)
        total_len = 16 + len(genlhdr) + len(payload)
        nlhdr = struct.pack("=IHHII", total_len, nl_type, flags, seq, self.pid)
        self.sock.sendall(nlhdr + genlhdr + payload)

        replies: list[tuple[int, dict[int, bytes]]] = []
        while True:
            data = self.sock.recv(65536)
            pos = 0
            done = False
            while pos + 16 <= len(data):
                msg_len, msg_type, msg_flags, msg_seq, _ = struct.unpack_from("=IHHII", data, pos)
                if msg_len < 16 or pos + msg_len > len(data):
                    break
                body = data[pos + 16:pos + msg_len]
                pos += nla_align(msg_len)
                if msg_seq != seq:
                    continue
                if msg_type == NLMSG_ERROR:
                    err = struct.unpack_from("=i", body, 0)[0]
                    if err < 0:
                        raise OSError(-err, os.strerror(-err))
                    done = True
                    break
                if msg_type == NLMSG_DONE:
                    done = True
                    break
                if len(body) >= 4:
                    rcmd = body[0]
                    replies.append((rcmd, parse_nlas(body[4:])))
                if not (msg_flags & NLM_F_MULTI):
                    done = True
            if done:
                break
        return replies

    def get_family_id(self, name: str = MAPE_SNAT_GENL_NAME) -> int:
        replies = self.request(
            GENL_ID_CTRL,
            NLM_F_REQUEST,
            CTRL_CMD_GETFAMILY,
            1,
            [(CTRL_ATTR_FAMILY_NAME, name.encode("ascii") + b"\x00")],
        )
        if not replies or CTRL_ATTR_FAMILY_ID not in replies[0][1]:
            raise RuntimeError(f"Generic Netlink family '{name}' not registered")
        return struct.unpack("=H", replies[0][1][CTRL_ATTR_FAMILY_ID])[0]


def expand_port_tokens(spec: str) -> list[int]:
    ports: set[int] = set()
    for raw in spec.replace(",", " ").split():
        if "-" in raw:
            parts = raw.split("-", 1)
            lo, hi = int(parts[0], 10), int(parts[1], 10)
        else:
            lo = hi = int(raw, 10)
        if lo < 1 or hi > 65535 or lo > hi:
            raise ValueError(f"invalid port range: {raw}")
        ports.update(range(lo, hi + 1))
    return sorted(ports)


def decode_policy(attrs: dict[int, bytes]) -> dict[str, object]:
    ifindex = struct.unpack("=I", attrs[MAPE_ATTR_IFINDEX])[0]
    try:
        ifname = socket.if_indextoname(ifindex)
    except OSError:
        ifname = f"ifindex:{ifindex}"
    return {
        "ifindex": ifindex,
        "iface": ifname,
        "public_ip": socket.inet_ntoa(attrs[MAPE_ATTR_PUBLIC_IP]),
        "port_count": struct.unpack("=I", attrs[MAPE_ATTR_PORT_COUNT])[0],
        "budget": struct.unpack("=I", attrs[MAPE_ATTR_BUDGET])[0],
        "stride": struct.unpack("=I", attrs[MAPE_ATTR_STRIDE])[0],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Control mape_snat kernel prototype")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_set = sub.add_parser("set", help="Install or replace policy for interface")
    p_set.add_argument("--iface", required=True)
    p_set.add_argument("--ip", required=True)
    p_set.add_argument("--ports", required=True, help="Comma/space separated ports or lo-hi ranges")
    p_set.add_argument("--reserve", default="", help="Reserved ports/ranges to exclude")
    p_set.add_argument("--budget", type=int, default=0, help="Max probe budget (0 = module default)")

    p_del = sub.add_parser("del", help="Delete policy for interface")
    p_del.add_argument("--iface", required=True)

    p_get = sub.add_parser("get", help="Query policy for interface or dump all")
    p_get.add_argument("--iface", default=None)

    sub.add_parser("stats", help="Show netns diagnostic statistics")

    args = parser.parse_args()

    with GenlClient() as ctl:
        try:
            fid = ctl.get_family_id()
        except OSError as exc:
            if exc.errno == 2:
                print(f"ERROR: Generic Netlink family '{MAPE_SNAT_GENL_NAME}' not loaded ({exc})", file=sys.stderr)
                return 2
            raise

        if args.cmd == "set":
            ifindex = socket.if_nametoindex(args.iface)
            public_ip = socket.inet_aton(args.ip)
            allowed = expand_port_tokens(args.ports)
            blocked = set(expand_port_tokens(args.reserve)) if args.reserve.strip() else set()
            ports = [p for p in allowed if p not in blocked]
            if not ports:
                print("ERROR: no usable ports left after reservations", file=sys.stderr)
                return 1
            attrs = [
                (MAPE_ATTR_IFINDEX, struct.pack("=I", ifindex)),
                (MAPE_ATTR_PUBLIC_IP, public_ip),
                (MAPE_ATTR_PORTS, struct.pack(f"={len(ports)}H", *ports)),
            ]
            if args.budget > 0:
                attrs.append((MAPE_ATTR_BUDGET, struct.pack("=I", args.budget)))
            ctl.request(fid, NLM_F_REQUEST | NLM_F_ACK, MAPE_CMD_SET_POLICY,
                        MAPE_SNAT_GENL_VERSION, attrs)
            res = {"ok": True, "iface": args.iface, "ifindex": ifindex,
                   "public_ip": args.ip, "port_count": len(ports)}
            print(json.dumps(res) if args.json else
                  f"set {args.iface} (ifindex={ifindex}) ip={args.ip} ports={len(ports)}")
            return 0

        if args.cmd == "del":
            ifindex = socket.if_nametoindex(args.iface)
            ctl.request(fid, NLM_F_REQUEST | NLM_F_ACK, MAPE_CMD_DEL_POLICY,
                        MAPE_SNAT_GENL_VERSION,
                        [(MAPE_ATTR_IFINDEX, struct.pack("=I", ifindex))])
            res = {"ok": True, "iface": args.iface, "ifindex": ifindex}
            print(json.dumps(res) if args.json else f"deleted {args.iface} (ifindex={ifindex})")
            return 0

        if args.cmd == "get":
            if args.iface:
                ifindex = socket.if_nametoindex(args.iface)
                replies = ctl.request(fid, NLM_F_REQUEST, MAPE_CMD_GET_POLICY,
                                      MAPE_SNAT_GENL_VERSION,
                                      [(MAPE_ATTR_IFINDEX, struct.pack("=I", ifindex))])
                item = decode_policy(replies[0][1])
                print(json.dumps(item) if args.json else
                      f"{item['iface']} (ifindex={item['ifindex']}): ip={item['public_ip']} "
                      f"ports={item['port_count']} budget={item['budget']} stride={item['stride']}")
            else:
                replies = ctl.request(fid, NLM_F_REQUEST | NLM_F_DUMP,
                                      MAPE_CMD_GET_POLICY, MAPE_SNAT_GENL_VERSION, [])
                items = [decode_policy(a) for _, a in replies]
                if args.json:
                    print(json.dumps(items))
                elif not items:
                    print("(no policies)")
                else:
                    for item in items:
                        print(f"{item['iface']} (ifindex={item['ifindex']}): ip={item['public_ip']} "
                              f"ports={item['port_count']} budget={item['budget']} stride={item['stride']}")
            return 0

        if args.cmd == "stats":
            replies = ctl.request(fid, NLM_F_REQUEST, MAPE_CMD_GET_STATS,
                                  MAPE_SNAT_GENL_VERSION, [])
            attrs = replies[0][1]
            stats = {
                name: struct.unpack("=Q", attrs[attr])[0]
                for attr, name in STAT_NAMES.items()
                if attr in attrs
            }
            if args.json:
                print(json.dumps(stats))
            else:
                for k, v in stats.items():
                    print(f"{k}={v}")
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
