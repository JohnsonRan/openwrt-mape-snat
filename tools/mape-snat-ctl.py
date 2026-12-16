#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Zero-dependency Generic Netlink client for the mape_snat kernel module."""
import argparse
import errno
import json
import os
import re
import socket
import struct
import sys

NETLINK_GENERIC = 16
SOL_NETLINK = 270
NETLINK_CAP_ACK = 10
RECV_BUF = 131072
NLM_F_REQUEST = 0x01
NLM_F_MULTI = 0x02
NLM_F_ACK = 0x04
NLM_F_DUMP = 0x300
NLM_F_DUMP_INTR = 0x10
DUMP_RETRIES = 5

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
MAPE_CMD_GET_POLICY_DETAIL = 5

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
MAPE_ATTR_IFNAME = 18
MAPE_ATTR_STAT_EXTENDED = 19
MAPE_ATTR_STAT_HOOK_REGISTERED = 20
MAPE_ATTR_PORT_BITMAP = 21
MAPE_ATTR_FLAGS = 22
MAPE_ATTR_STAT_EIM_HITS = 23
MAPE_ATTR_STAT_EIM_MISSES = 24
MAPE_ATTR_STAT_EIM_CONFLICTS = 25
MAPE_ATTR_STAT_EIM_ACTIVE = 26
MAPE_ATTR_STAT_EIM_EVICTIONS = 27
MAPE_SNAT_BITMAP_BYTES = 8192
MAPE_POLICY_F_EIM_UDP = 1 << 0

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
    MAPE_ATTR_STAT_EXTENDED: "extended",
    MAPE_ATTR_STAT_HOOK_REGISTERED: "hook_registered",
    MAPE_ATTR_STAT_EIM_HITS: "eim_hits",
    MAPE_ATTR_STAT_EIM_MISSES: "eim_misses",
    MAPE_ATTR_STAT_EIM_CONFLICTS: "eim_conflicts",
    MAPE_ATTR_STAT_EIM_ACTIVE: "eim_active",
    MAPE_ATTR_STAT_EIM_EVICTIONS: "eim_evictions",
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
        # Without this an error ACK echoes the whole request, which can exceed
        # the receive buffer for a large port list. request() still detects that.
        try:
            self.sock.setsockopt(SOL_NETLINK, NETLINK_CAP_ACK, 1)
        except OSError:
            pass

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
        dump_intr = False
        while True:
            data, _, recv_flags, _ = self.sock.recvmsg(RECV_BUF)
            if not data:
                raise OSError(errno.EPIPE, "netlink socket returned no data")
            # The rest of a cut datagram is gone; waiting for it would hang.
            if recv_flags & socket.MSG_TRUNC:
                raise OSError(errno.EMSGSIZE, "netlink reply truncated")
            pos = 0
            done = False
            while pos + 16 <= len(data):
                msg_len, msg_type, msg_flags, msg_seq, _ = struct.unpack_from("=IHHII", data, pos)
                if msg_len < 16 or pos + msg_len > len(data):
                    raise OSError(errno.EBADMSG, "malformed netlink reply")
                body = data[pos + 16:pos + msg_len]
                pos += nla_align(msg_len)
                if msg_seq != seq:
                    continue
                if msg_flags & NLM_F_DUMP_INTR:
                    dump_intr = True
                if msg_type == NLMSG_ERROR:
                    err = struct.unpack_from("=i", body, 0)[0]
                    if err < 0:
                        raise OSError(-err, os.strerror(-err))
                    done = True
                    break
                if msg_type == NLMSG_DONE:
                    # A dump that failed part-way reports its errno here.
                    if len(body) >= 4:
                        err = struct.unpack_from("=i", body, 0)[0]
                        if err < 0:
                            raise OSError(-err, os.strerror(-err))
                    done = True
                    break
                if len(body) >= 4:
                    rcmd = body[0]
                    replies.append((rcmd, parse_nlas(body[4:])))
                if not (msg_flags & NLM_F_MULTI):
                    done = True
            if done:
                break
        if dump_intr:
            # Drained, but entries may be skipped or repeated: caller retries.
            raise BlockingIOError(errno.EAGAIN, "policy list changed during dump")
        return replies

    def dump(self, nl_type: int, cmd: int, version: int,
             attrs: list[tuple[int, bytes]]) -> list[tuple[int, dict[int, bytes]]]:
        for attempt in range(DUMP_RETRIES):
            try:
                return self.request(nl_type, NLM_F_REQUEST | NLM_F_DUMP, cmd, version, attrs)
            except BlockingIOError:
                if attempt + 1 == DUMP_RETRIES:
                    raise
        raise AssertionError("unreachable")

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
        match = re.fullmatch(r"([0-9]{1,5})(?:[-:]([0-9]{1,5}))?", raw)
        if not match:
            raise ValueError(f"invalid port range: {raw}")
        lo = int(match[1])
        hi = int(match[2] or match[1])
        if lo < 1 or hi > 65535 or lo > hi:
            raise ValueError(f"invalid port range: {raw}")
        ports.update(range(lo, hi + 1))
    return sorted(ports)


def port_ranges(bits: bytes) -> str:
    if len(bits) != MAPE_SNAT_BITMAP_BYTES or bits[0] & 1:
        raise ValueError("invalid port bitmap")
    ranges = []
    start = None
    for p in range(1, 65537):
        if p < 65536 and bits[p >> 3] & (1 << (p & 7)):
            if start is None:
                start = p
        elif start is not None:
            ranges.append(str(start) if start == p - 1 else f"{start}-{p - 1}")
            start = None
    return ",".join(ranges)


def decode_policy(attrs: dict[int, bytes]) -> dict[str, object] | None:
    """Decode one policy reply, or return None if it lacks a field (as the C client)."""
    u32_fields = (MAPE_ATTR_PORT_COUNT, MAPE_ATTR_BUDGET, MAPE_ATTR_STRIDE)
    if (len(attrs.get(MAPE_ATTR_PUBLIC_IP, b"")) != 4 or
            any(len(attrs.get(a, b"")) != 4 for a in u32_fields) or
            (MAPE_ATTR_IFNAME not in attrs and len(attrs.get(MAPE_ATTR_IFINDEX, b"")) != 4)):
        return None
    out: dict[str, object] = {}
    if MAPE_ATTR_IFNAME in attrs:
        out["ifname"] = attrs[MAPE_ATTR_IFNAME].rstrip(b"\x00").decode("utf-8", errors="replace")
    else:
        ifindex = struct.unpack("=I", attrs[MAPE_ATTR_IFINDEX])[0]
        try:
            ifname = socket.if_indextoname(ifindex)
        except OSError:
            ifname = f"ifindex:{ifindex}"
        out["ifindex"] = ifindex
        out["iface"] = ifname
    out["public_ip"] = socket.inet_ntoa(attrs[MAPE_ATTR_PUBLIC_IP])
    out["port_count"] = struct.unpack("=I", attrs[MAPE_ATTR_PORT_COUNT])[0]
    out["budget"] = struct.unpack("=I", attrs[MAPE_ATTR_BUDGET])[0]
    out["stride"] = struct.unpack("=I", attrs[MAPE_ATTR_STRIDE])[0]
    raw_flags = attrs.get(MAPE_ATTR_FLAGS)
    flags = struct.unpack_from("=I", raw_flags, 0)[0] if raw_flags and len(raw_flags) >= 4 else 0
    out["eim_udp"] = bool(flags & MAPE_POLICY_F_EIM_UDP)
    return out


def format_policy_text(item: dict[str, object]) -> str:
    eim_str = "udp" if item.get("eim_udp") else "off"
    if "ifname" in item:
        return (f"{item['ifname']} (ifname): ip={item['public_ip']} "
                f"ports={item['port_count']} budget={item['budget']} stride={item['stride']} eim={eim_str}")
    return (f"{item['iface']} (ifindex={item['ifindex']}): ip={item['public_ip']} "
            f"ports={item['port_count']} budget={item['budget']} stride={item['stride']} eim={eim_str}")


def add_selector_args(parser: argparse.ArgumentParser, required: bool) -> None:
    grp = parser.add_mutually_exclusive_group(required=required)
    grp.add_argument("--iface", default=None, help="Existing interface name (resolved to ifindex)")
    grp.add_argument("--ifname", default=None, help="Interface name match (does not require device to exist yet)")


def pack_selector(args: argparse.Namespace) -> tuple[list[tuple[int, bytes]], dict[str, object], str]:
    if args.ifname is not None:
        if (not args.ifname or args.ifname in (".", "..") or
                re.search(r"[/: \t\r\n\v\f]", args.ifname) or len(args.ifname.encode()) >= 16):
            raise ValueError(f"invalid interface name: {args.ifname}")
        return (
            [(MAPE_ATTR_IFNAME, args.ifname.encode("utf-8") + b"\x00")],
            {"ifname": args.ifname},
            f"{args.ifname} (ifname)",
        )
    ifindex = socket.if_nametoindex(args.iface)
    return (
        [(MAPE_ATTR_IFINDEX, struct.pack("=I", ifindex))],
        {"iface": args.iface, "ifindex": ifindex},
        f"{args.iface} (ifindex={ifindex})",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Control mape_snat kernel prototype")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_set = sub.add_parser("set", help="Install or replace policy for interface")
    add_selector_args(p_set, required=True)
    p_set.add_argument("--ip", required=True)
    p_set.add_argument("--ports", required=True, help="Comma/space separated ports or lo-hi ranges")
    p_set.add_argument("--reserve", default="", help="Reserved ports/ranges to exclude")
    p_set.add_argument("--budget", default="0", help="Max probe budget (0 = module default)")
    p_set.add_argument("--eim", action="store_true", help="Enable UDP endpoint-independent mapping")

    p_del = sub.add_parser("del", help="Delete policy for interface")
    add_selector_args(p_del, required=True)

    p_get = sub.add_parser("get", help="Query policy for interface or dump all")
    add_selector_args(p_get, required=False)
    p_get.add_argument("--show-ports", action="store_true", help="Read the effective port ranges (admin only)")

    sub.add_parser("stats", help="Show netns diagnostic statistics")

    args = parser.parse_args()
    if args.cmd == "get" and args.show_ports and args.iface is None and args.ifname is None:
        parser.error("--show-ports requires a single selector")

    with GenlClient() as ctl:
        try:
            fid = ctl.get_family_id()
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                print(f"ERROR: Generic Netlink family '{MAPE_SNAT_GENL_NAME}' not loaded ({exc})", file=sys.stderr)
                return 2
            raise
        except RuntimeError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

        if args.cmd == "set":
            sel_attrs, sel_meta, sel_label = pack_selector(args)
            if not re.fullmatch(r"[0-9]+", args.budget) or int(args.budget) > 0xffffffff:
                raise ValueError(f"invalid --budget '{args.budget}'")
            args.budget = int(args.budget)
            public_ip = socket.inet_pton(socket.AF_INET, args.ip)
            if not any(public_ip):
                raise ValueError(f"invalid public IPv4 address '{args.ip}'")
            allowed = expand_port_tokens(args.ports)
            blocked = set(expand_port_tokens(args.reserve)) if args.reserve.strip() else set()
            ports = [p for p in allowed if p not in blocked]
            if not ports:
                print("ERROR: no usable ports left after reservations", file=sys.stderr)
                return 1
            attrs = [*sel_attrs, (MAPE_ATTR_PUBLIC_IP, public_ip)]
            if 4 + 2 * len(ports) > 0xffff:
                bits = bytearray(MAPE_SNAT_BITMAP_BYTES)
                for port in ports:
                    bits[port >> 3] |= 1 << (port & 7)
                attrs.append((MAPE_ATTR_PORT_BITMAP, bytes(bits)))
            else:
                attrs.append((MAPE_ATTR_PORTS, struct.pack(f"={len(ports)}H", *ports)))
            if args.budget > 0:
                attrs.append((MAPE_ATTR_BUDGET, struct.pack("=I", args.budget)))
            flags = MAPE_POLICY_F_EIM_UDP if args.eim else 0
            if flags:
                attrs.append((MAPE_ATTR_FLAGS, struct.pack("=I", flags)))
            ctl.request(fid, NLM_F_REQUEST | NLM_F_ACK, MAPE_CMD_SET_POLICY,
                        MAPE_SNAT_GENL_VERSION, attrs)
            res = {"ok": True, **sel_meta,
                   "public_ip": args.ip, "port_count": len(ports),
                   "eim_udp": bool(flags)}
            print(json.dumps(res) if args.json else
                  f"set {sel_label} ip={args.ip} ports={len(ports)}" +
                  (" eim=udp" if flags else ""))
            return 0

        if args.cmd == "del":
            sel_attrs, sel_meta, sel_label = pack_selector(args)
            ctl.request(fid, NLM_F_REQUEST | NLM_F_ACK, MAPE_CMD_DEL_POLICY,
                        MAPE_SNAT_GENL_VERSION, sel_attrs)
            res = {"ok": True, **sel_meta}
            print(json.dumps(res) if args.json else f"deleted {sel_label}")
            return 0

        if args.cmd == "get":
            if args.iface is not None or args.ifname is not None:
                sel_attrs, _, _ = pack_selector(args)
                cmd = MAPE_CMD_GET_POLICY_DETAIL if args.show_ports else MAPE_CMD_GET_POLICY
                replies = ctl.request(fid, NLM_F_REQUEST, cmd, MAPE_SNAT_GENL_VERSION, sel_attrs)
                item = decode_policy(replies[0][1]) if replies else None
                if item is None:
                    raise RuntimeError("GET_POLICY returned incomplete data")
                if args.show_ports:
                    item["port_ranges"] = port_ranges(replies[0][1].get(MAPE_ATTR_PORT_BITMAP, b""))
                print(json.dumps(item) if args.json else format_policy_text(item))
                if args.show_ports and not args.json:
                    print(f"port_ranges={item['port_ranges']}")
            else:
                replies = ctl.dump(fid, MAPE_CMD_GET_POLICY, MAPE_SNAT_GENL_VERSION, [])
                items = [item for _, a in replies if (item := decode_policy(a)) is not None]
                if args.json:
                    print(json.dumps(items))
                elif not items:
                    print("(no policies)")
                else:
                    for item in items:
                        print(format_policy_text(item))
            return 0

        if args.cmd == "stats":
            replies = ctl.request(fid, NLM_F_REQUEST, MAPE_CMD_GET_STATS,
                                  MAPE_SNAT_GENL_VERSION, [])
            if not replies:
                raise RuntimeError("GET_STATS returned no data")
            attrs = replies[0][1]
            stats = {
                name: struct.unpack_from("=Q", attrs[attr])[0]
                for attr, name in STAT_NAMES.items()
                if len(attrs.get(attr, b"")) >= 8
            }
            if args.json:
                print(json.dumps(stats))
            else:
                for k, v in stats.items():
                    print(f"{k}={v}")
            return 0

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
