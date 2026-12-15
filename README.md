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
`rmmod`/`insmod` reload with zero kernel/LOCKDEP diagnostics). Live TR3000 router
runtime, flow offloading, and NTT encapsulation remain untested on physical
hardware until flashed; keep weighted nftables as the default fallback until
verified on target hardware. See [evidence and limits](docs/feasibility.md) and
[OpenWrt packaging](openwrt/README.md).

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
  over Generic Netlink (`mape_snat` family, managed via `tools/mape-snat-ctl.c`
  or `tools/mape-snat-ctl.py`). Port set calculation, forwarding reservations
  and netifd/fw4 integration remain external (handled by `luci-app-jp-ipoe`).
- Policies can match by `--ifname` (device-name match usable before netifd
  creates `map-<cfg>`, surviving tunnel recreations until explicit deletion) or
  by `--iface` (`ifindex` match, automatically removed on `NETDEV_UNREGISTER`).
- `mape_snat.ko` handles IPv4 TCP, UDP and ICMP on configured egress policies;
  non-MAP-E interfaces pass through untouched for existing `fw4` NAT.
- No performance claim: userspace simulation counts are not throughput, CPU or packet loss.

License: GPL-2.0-only.
