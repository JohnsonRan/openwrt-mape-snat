# openwrt-mape-snat

Cross-block MAP-E source NAT kernel module (`kmod-mape-snat`) and zero-dependency
Generic Netlink control utility (`mape-snat-ctl`), built to work standalone or as
an optional SNAT backend for `luci-app-jp-ipoe`.

**Verification status:** Both `mape_probe.ko` and `mape_snat.ko` compile and pass
modpost symbol checks on the OpenWrt `mediatek/filogic` 6.18.67 SDK (AArch64) and
the disposable Linux 6.18.67 KVM VM kernel, and `openwrt/mape-snat/Makefile`
packages `kmod-mape-snat` and `mape-snat-ctl` for OpenWrt (`aarch64_cortex-a53`). Inside
a disposable 4-vCPU KVM Linux 6.18.67 VM (`LOCKDEP` + `PROVE_RCU`), `mape_snat.ko`
passes back-to-back 3-namespace runs with both `mape-snat-ctl.py` and the C
`mape-snat-ctl` binary (`fw4` preemption & bypass coexistence, 32-way concurrent
UDP, 16-way concurrent TCP across hot policy replacement, ICMP echo, cross-block
exhaustion without leaking reserved ports, `NETDEV_UNREGISTER`, `--ifname`
pre-creation & tunnel recreation survival, reaper drain, and clean
`rmmod`/`insmod` reload with zero kernel/LOCKDEP diagnostics). A field report
for the previous build showed normal operation on a real router. The changes
below have been tested in the VM, not on that router. See
[evidence and limits](docs/feasibility.md) and [OpenWrt packaging](openwrt/README.md).

## Run on a Linux test host

| Command | Requirements | What runs |
|---|---|---|
| `make test` | make, C11 compiler and pthreads | Selector, hybrid order, reservations, exhaustion, 16-thread storm and claim lifecycle tests |
| `make coverage` | same | Compare linear, dispersed, mixed and hybrid orders at all 1,004 starts |
| `sudo make netns` | Python 3, util-linux, iproute2, nftables, namespace privileges | Stock Linux SNAT conflict, control and destination reuse, entirely on loopback in a fresh namespace |
| `sudo make kmod-netns` | Same + loaded `mape_snat.ko` (skips cleanly if absent) | 3-netns live data-plane suite (`tools/mape-snat-ctl.py`), TCP/UDP/ICMP, hot update and teardown |
| `sh tools/build-vm-kernel.sh` | `virtme-ng`, curl, kernel build dependencies | Build the Linux 6.18.67 VM kernel (`virtme-ng` defaults + `tools/vm-kernel.config`) that `make vm-test` boots |
| `make vm-test` | `virtme-ng`, QEMU/KVM and built Linux 6.18.67 VM kernel | Disposable 4-vCPU KVM run loading `mape_probe.ko` / `mape_snat.ko`, running `kmod_netns.py` twice + `dmesg` check; with `JP_IPOE_DIR=<luci-app-jp-ipoe checkout>`, also its live nft ↔ kmod backend switch, including the UDP EIM toggle. CI runs this in `.github/workflows/vm-test.yml` |
| `make probe` | Matching kernel build tree, toolchain, nm | Compile and modpost-verify `mape_probe.ko` and `mape_snat.ko`; no insertion |
| `make clean` | make | Remove local build outputs |

For a kernel built with LLVM use `make LLVM=1 probe`. Override `KDIR` with
a configured kernel output tree if needed. Build on a Linux filesystem.
`mape_probe.ko` has no hooks and intentionally refuses to load. Do **not** install
`mape_snat.ko` on a production router before running disposable VM/router tests.
[OpenWrt prerequisites](openwrt/README.md).

## Checking a running policy

```sh
mape-snat-ctl --json get
mape-snat-ctl --json get --ifname map-wan --show-ports
mape-snat-ctl set --ifname map-wan --ip 192.0.2.1 --ports 1250-1252 --eim --ecmp
mape-snat-ctl stats
mape-snat-ctl ecmp
```

Use the selector that installed the policy (`--iface` for an ifindex key).
The privileged single-policy query adds `port_ranges`, the actual set after
reservations, in a format accepted by `--ports`. Dumps remain compact. The
module and both clients share one Generic Netlink ABI with no compatibility
layer; build and install them from the same source.

Passing `--eim` to `set` enables soft UDP endpoint-independent mapping
(`eim_udp: true`): outbound UDP flows from the same `(orig_zone, src_ip, src_port)`
reuse one public port across destinations whenever that port remains legal and
available for the 5-tuple, while falling back to shared multi-destination
hybrid selection under port saturation so 240-port v6plus and 1,008-port OCN
pools do not exhaust earlier. Inbound filtering stays address- and
port-dependent (Port-Restricted Cone NAT via `fw4`; no EIF / firewall bypass).
`port_use` tracking is netns-wide, live `IPS_ASSURED` entries are protected
from bucket eviction, and disabling or deleting the last `--eim` policy drains
cached entries. TCP and ICMP remain unaffected. `stats` reports
`eim_hits`, `eim_misses`, `eim_conflicts`, `eim_active`, and `eim_evictions`.

Passing `--ecmp` to `set` enables passive TCP+UDP ECMP-aware port selection
(`ecmp: true`): the module records outbound TCP `SYN` and first-packet UDP
timestamps on the SNAT hook, measures TCP `SYN` → `SYN-ACK` RTT on
`NF_INET_PRE_ROUTING`, and measures UDP first-reply RTT (covering QUIC/HTTP3,
WireGuard, DTLS, etc.) on a per-policy `NF_NETDEV_INGRESS` hook at priority
`-1` (ahead of `fw4` flowtable ingress at priority `0`, attached to both the
policy device for plain IPv4 and, for `ARPHRD_TUNNEL6` MAP-E tunnels, the
underlying uplink device(s) for outer IPv6 `IPPROTO_IPIP` 4-in-6 flowtable
acceleration; `NF_INET_PRE_ROUTING` remains the fallback for non-zero conntrack
zones or kernels without `CONFIG_NETFILTER_INGRESS`; ingress hooks fast-exit on
an empty `udp_inflight_active` counter so bulk traffic adds no hash/lock
overhead). Note that pre-conntrack ingress timing covers default conntrack zone
0 and cannot observe hardware-offloaded replies that bypass software ingress.
High-latency destinations (`RTT >= 50 ms`, excluding retransmits) are
auto-admitted independently per `(proto, dst_ip, dst_port)` into a bounded
2,048-destination table with cold-first eviction protecting warmed targets and
`< 25 ms` hysteresis de-admission for local destinations admitted on a
transient spike (Top-32 ports per destination, 30-minute port TTL with 5-minute
stale-RTT snap, 60-minute destination idle TTL, per-port `α = 1/2` and
asymmetric explore-baseline EWMA tracking upward RTT shifts faster, 2.5 s
timeout with escalating `fails * 60 s` cooldown that clears only on a real
reply). Once warmed (`>= 4` healthy ports), destinations keep exploiting
remaining good ports even if fewer than 4 remain fresh (temporarily raising
explore from 20% to 33% to replenish), rotating across up to 4 near-best ports
(within 5 ms of the best) to keep fast ports refreshed and spread `TIME_WAIT`,
and preferring up to 16 policy-eligible candidates in the fast half below
baseline (`score <= max((best + baseline) / 2, best + 5 ms)`), immediately
falling back to the standard selector if candidates are busy or reserved. When combined with `--eim`, existing UDP
EIM bindings always take priority to preserve RFC 4787 endpoint-independent
mapping, while brand-new UDP sockets prefer free (`port_use == 0`) ECMP
candidates and anchor them into EIM. Disabling or deleting the last `--ecmp`
policy unregisters all ECMP hooks and drains tracked targets. `stats` reports
`ecmp_hits`, `ecmp_explores`, `ecmp_fallbacks`, `ecmp_samples`,
`ecmp_timeouts`, and `ecmp_dsts_active`; `mape-snat-ctl ecmp` dumps live
tracked destinations (`proto`, `baseline` vs `best` RTT).

Without a positive `--budget`, the module tries 64 candidates first, then
continues up to 1,024 total when the per-policy rate limit permits. A positive
budget is a hard limit, clamped to the port count. `get` reports the maximum.
`extended` counts continuations, not necessarily successful mappings.
`budget_miss` counts incomplete searches; `exhausted` counts complete walks
without a usable candidate. `claim_overflow` counts individual candidates
skipped because their bucket was full. `selected` is cumulative, not a count of
open connections. `hook_registered` should settle to 0 after the last policy
is removed.

## Scope

- The kernel module consumes a prevalidated, immutable bitmap of allowed ports
  over Generic Netlink (`mape_snat` family, managed via `tools/mape-snat-ctl.c`
  or `tools/mape-snat-ctl.py`). Port set calculation, forwarding reservations
  and netifd/fw4 integration remain external (handled by `luci-app-jp-ipoe`).
- Policies can match by `--ifname` (device-name match usable before netifd
  creates `map-<cfg>`, surviving tunnel recreations until explicit deletion) or
  by `--iface` (`ifindex` match, automatically removed on `NETDEV_UNREGISTER`).
- `mape_snat.ko` handles IPv4 TCP, UDP and ID-bearing ICMP requests on
  configured egress policies; non-MAP-E interfaces pass through untouched for
  existing `fw4` NAT.
- Kernel requirement: **Linux 6.2+** to compile (`get_random_u32_below()`;
  OpenWrt 23.05 / Linux 5.15 is not supported). The confirm-vs-retire recheck
  also assumes conntrack hashes the tuple before setting `IPS_CONFIRMED`
  (present in Linux 6.18 and current 6.6/6.12 stable kernels such as OpenWrt
  24.10+ / SNAPSHOT; older 6.6/6.12 point releases leave a narrow race window
  whose worst case is a confirm-time clash drop).
- No performance claim: userspace simulation counts are not throughput, CPU or packet loss.

License: GPL-2.0-only.
