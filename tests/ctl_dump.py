#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Policy dump handling in psnat-ctl.py, driven by scripted Netlink replies."""
import errno
import importlib.util
import pathlib
import socket
import struct

CTL = pathlib.Path(__file__).resolve().parent.parent / "tools" / "psnat-ctl.py"
spec = importlib.util.spec_from_file_location("psnat_ctl", CTL)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

FID = 0x20


def nlmsg(msg_type, flags, seq, payload):
    hdr = struct.pack("=IHHII", 16 + len(payload), msg_type, flags, seq, 1)
    return hdr + payload + b"\0" * (m.nla_align(len(payload)) - len(payload))


class FakeSock:
    """Answers each request with one whole dump: a "wan" policy, then DONE."""

    def __init__(self, scenario):
        self.scenario = scenario
        self.sends = 0
        self.recvs = 0
        self.seq = 0

    def sendall(self, data):
        _, _, flags, self.seq, _ = struct.unpack_from("=IHHII", data, 0)
        assert flags & m.NLM_F_DUMP == m.NLM_F_DUMP
        self.sends += 1

    def recvmsg(self, bufsize):
        # A client that keeps reading after a bad datagram would spin here.
        self.recvs += 1
        assert self.recvs < 16
        data = self.dump_reply()
        assert len(data) <= bufsize
        if self.scenario == "truncated":
            return data, [], socket.MSG_TRUNC, None
        if self.scenario == "malformed":
            # The first message claims more bytes than the datagram holds.
            data = struct.pack("=I", len(data) + 64) + data[4:]
        return data, [], 0, None

    def dump_reply(self):
        intr = m.NLM_F_DUMP_INTR if (
            self.scenario == "intr_always"
            or (self.scenario == "intr_once" and self.sends == 1)) else 0
        done_err = -errno.EIO if self.scenario == "done_eio" else 0
        attrs = [
            m.pack_nla(m.PSNAT_ATTR_IFNAME, b"wan\0"),
            m.pack_nla(m.PSNAT_ATTR_PUBLIC_IP, bytes([192, 0, 2, 1])),
            m.pack_nla(m.PSNAT_ATTR_PORT_COUNT, struct.pack("=I", 2)),
            m.pack_nla(m.PSNAT_ATTR_BUDGET, struct.pack("=I", 2)),
            m.pack_nla(m.PSNAT_ATTR_STRIDE, struct.pack("=I", 1)),
            m.pack_nla(m.PSNAT_ATTR_FLAGS, struct.pack(
                "=I", m.PSNAT_POLICY_F_EIM_UDP if self.scenario == "clean_eim" else 0)),
        ]
        genl = struct.pack("=BBH", m.PSNAT_CMD_GET_POLICY, m.PSNAT_GENL_VERSION, 0)
        return (nlmsg(FID, m.NLM_F_MULTI | intr, self.seq, genl + b"".join(attrs))
                + nlmsg(m.NLMSG_DONE, m.NLM_F_MULTI | intr, self.seq,
                        struct.pack("=i", done_err)))


def client(scenario):
    c = object.__new__(m.GenlClient)
    c.sock = FakeSock(scenario)
    c.pid = 1
    c.seq = 0
    return c


def dump(c):
    return c.dump(FID, m.PSNAT_CMD_GET_POLICY, m.PSNAT_GENL_VERSION, [])


def main():
    c = client("clean")
    replies = dump(c)
    decoded = [m.decode_policy(a) for _, a in replies]
    assert c.sock.sends == 1 and [p["ifname"] for p in decoded] == ["wan"] and not decoded[0]["eim_udp"]
    print("PASS: clean dump with zero PSNAT_ATTR_FLAGS reports eim_udp False")

    c = client("clean_eim")
    replies = dump(c)
    decoded = [m.decode_policy(a) for _, a in replies]
    assert c.sock.sends == 1 and decoded[0]["ifname"] == "wan" and decoded[0]["eim_udp"]
    print("PASS: clean dump with PSNAT_POLICY_F_EIM_UDP reports eim_udp True")

    complete = replies[0][1]
    broken = [{k: v for k, v in complete.items() if k != missing}
              for missing in (m.PSNAT_ATTR_IFNAME, m.PSNAT_ATTR_PUBLIC_IP,
                              m.PSNAT_ATTR_STRIDE, m.PSNAT_ATTR_FLAGS)]
    broken.append({**complete, m.PSNAT_ATTR_BUDGET: b"\0\0"})
    for attrs in broken:
        try:
            m.decode_policy(attrs)
        except ValueError:
            continue
        raise AssertionError(f"accepted malformed policy {attrs}")
    print("PASS: a missing or short policy attribute raises ValueError, not skipped")

    assert m.to_json([decoded[0]]) == (
        '[{"ifname":"wan","public_ip":"192.0.2.1","port_count":2,'
        '"budget":2,"stride":1,"eim_udp":true,"eif_udp":false,"ecmp":false,"masquerade":false,"gateway_only":false}]'), m.to_json([decoded[0]])
    print("PASS: JSON output matches the C client's compact layout")

    listed = m.decode_policy({**complete, m.PSNAT_ATTR_EIF_CGROUPS: b"services/a,services/b\0"})
    assert listed["eif_cgroups"] == ["services/a", "services/b"] and "eif_cgroups" not in decoded[0], listed
    print("PASS: router services covered by EIF decode as a list")

    ecmp_ok = {
        m.PSNAT_ATTR_ECMP_PROTO: struct.pack("=B", socket.IPPROTO_UDP),
        m.PSNAT_ATTR_ECMP_DST_IP: socket.inet_pton(socket.AF_INET, "202.141.160.110"),
        m.PSNAT_ATTR_ECMP_PUBLIC_IP: socket.inet_pton(socket.AF_INET, "192.0.2.1"),
        m.PSNAT_ATTR_ECMP_DST_PORT: struct.pack("=H", 443),
        m.PSNAT_ATTR_ECMP_BASELINE_US: struct.pack("=I", 150000),
        m.PSNAT_ATTR_ECMP_BEST_US: struct.pack("=I", 80000),
        m.PSNAT_ATTR_ECMP_BEST_PORT: struct.pack("=H", 7020),
        m.PSNAT_ATTR_ECMP_PORT_COUNT: struct.pack("=I", 8),
        m.PSNAT_ATTR_ECMP_HITS: struct.pack("=Q", 12),
    }
    ecmp_row = m.decode_ecmp(ecmp_ok)
    assert m.to_json([ecmp_row]) == (
        '[{"proto":"udp","dst_ip":"202.141.160.110","dst_port":443,"public_ip":"192.0.2.1",'
        '"baseline_us":150000,"best_us":80000,"best_port":7020,"port_count":8,"hits":12}]'
    ), m.to_json([ecmp_row])
    for bad in (
        {k: v for k, v in ecmp_ok.items() if k != m.PSNAT_ATTR_ECMP_PROTO},
        {**ecmp_ok, m.PSNAT_ATTR_ECMP_PROTO: b""},
        {**ecmp_ok, m.PSNAT_ATTR_ECMP_PROTO: b"\x11\x00"},
    ):
        try:
            m.decode_ecmp(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted malformed ecmp proto attr: {bad}")
    print("PASS: ECMP dump decoder validates PSNAT_ATTR_ECMP_PROTO and matches compact JSON")

    c = client("done_eio")
    try:
        dump(c)
    except OSError as exc:
        assert exc.errno == errno.EIO and c.sock.sends == 1, exc
    else:
        raise AssertionError("NLMSG_DONE carrying -EIO was taken as success")
    print("PASS: NLMSG_DONE carrying -EIO fails the dump instead of listing it")

    c = client("intr_once")
    replies = dump(c)
    assert c.sock.sends == 2 and len(replies) == 1, (c.sock.sends, replies)
    print("PASS: NLM_F_DUMP_INTR discards the listing and the retry lists it once")

    c = client("intr_always")
    try:
        dump(c)
    except BlockingIOError as exc:
        assert exc.errno == errno.EAGAIN and c.sock.sends == m.DUMP_RETRIES, exc
    else:
        raise AssertionError("persistent NLM_F_DUMP_INTR was taken as success")
    print("PASS: persistent NLM_F_DUMP_INTR fails after the retry limit")

    for scenario, code, what in (
            ("truncated", errno.EMSGSIZE, "a datagram larger than the buffer"),
            ("malformed", errno.EBADMSG, "a message overrunning its datagram")):
        c = client(scenario)
        try:
            dump(c)
        except OSError as exc:
            assert exc.errno == code and c.sock.sends == 1 and c.sock.recvs == 1, exc
        else:
            raise AssertionError(f"{scenario} reply was taken as success")
        print(f"PASS: {what} fails instead of waiting for the rest")


if __name__ == "__main__":
    main()
