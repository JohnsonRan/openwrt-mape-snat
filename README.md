# openwrt-mape-snat

Can an optional OpenWrt component choose a free MAP-E source port across
disjoint blocks **before** setting up SNAT? This is a local feasibility lab,
not an installable driver or a replacement for luci-app-jp-ipoe.

**Result so far:** Both `mape_probe.ko` and `mape_snat.ko` compile and pass modpost
symbol checks on WSL Linux 7.3.8 and the OpenWrt mediatek/filogic 6.18.67 SDK.
In addition, `mape_snat.ko` has been inserted and verified live inside a
disposable 4-vCPU KVM Linux 6.18.67 VM (with `LOCKDEP` and `PROVE_RCU` enabled)
via `make vm-test` across two back-to-back 3-namespace runs (`fw4` preemption &
bypass coexistence, 32-way concurrent UDP, 16-way concurrent TCP across hot
policy replacement, ICMP echo, cross-block exhaustion without leaking reserved
ports, `NETDEV_UNREGISTER`, reaper drain, and clean `rmmod`/`insmod` reload with
zero kernel/LOCKDEP diagnostics). Target ARM64 TR3000 hardware, flow offloading,
and live NTT encapsulation remain untested; keep weighted nftables as the
production path until target-device testing completes. See
[evidence and limits](docs/feasibility.md).

## Run on a Linux test host

| Command | Requirements | What runs |
|---|---|---|
| `make test` | make, C11 compiler and pthreads | Selector, hybrid order, reservations, exhaustion, 16-thread storm and claim lifecycle tests |
| `make coverage` | same | Compare linear, dispersed, mixed and hybrid orders at all 1,004 starts |
| `sudo make netns` | Python 3, util-linux, iproute2, nftables, namespace privileges | Stock Linux SNAT conflict, control and destination reuse, entirely on loopback in a fresh namespace |
| `sudo make kmod-netns` | Same + loaded `mape_snat.ko` (skips cleanly if absent) | 3-netns live data-plane suite (`tools/mape-snat-ctl.py`), TCP/UDP/ICMP, hot update and teardown |
| `make vm-test` | `virtme-ng`, QEMU/KVM and built Linux 6.18.67 VM kernel | Disposable 4-vCPU KVM run loading `mape_probe.ko` / `mape_snat.ko`, running `kmod_netns.py` twice + `dmesg` check |
| `make probe` | Matching kernel build tree, toolchain, nm | Compile and modpost-verify `mape_probe.ko` and `mape_snat.ko`; no insertion |
| `make clean` | make | Remove local build outputs |

For a kernel built with LLVM use `make LLVM=1 probe`. Override `KDIR` with
a configured kernel output tree if needed. Build on a Linux filesystem.
`mape_probe.ko` has no hooks and intentionally refuses to load. Do **not** install
`mape_snat.ko` on a production router before running disposable VM/router tests.
[OpenWrt prerequisites](openwrt/README.md).

## Scope

- The kernel module consumes a prevalidated, immutable vector of allowed ports
  over Generic Netlink (`mape_snat` family, managed via `tools/mape-snat-ctl.py`).
  Port set calculation, forwarding reservations and netifd/fw4 integration remain external.
- `mape_snat.ko` handles IPv4 TCP, UDP and ICMP on configured egress `ifindex`
  policies; non-MAP-E interfaces pass through untouched for existing `fw4` NAT.
- No performance claim: userspace simulation counts are not throughput, CPU or packet loss.

License: GPL-2.0-only.
