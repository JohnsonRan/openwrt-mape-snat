# openwrt-mape-snat

Can an optional OpenWrt component choose a free MAP-E source port across
disjoint blocks **before** setting up SNAT? This is a local feasibility lab,
not an installable driver or a replacement for luci-app-jp-ipoe.

**Result so far:** Both the minimal API probe (`mape_probe.ko`) and the full
per-netns prototype (`mape_snat.ko`, using `nf_nat_ipv4_register_fn`, a hybrid
port permutation, a bounded 128×8 pending-claim table with Dekker-linearizable
post-claim recheck, and a Generic Netlink control plane) compile and pass
modpost symbol checks on both WSL Linux 7.3.8 and the OpenWrt mediatek/filogic
6.18.67 SDK. `mape_snat.ko` has **not** been inserted or runtime-tested on a live
kernel yet; keep weighted nftables as the production path until disposable-kernel
testing completes. See [evidence and limits](docs/feasibility.md).

## Run on a Linux test host

| Command | Requirements | What runs |
|---|---|---|
| `make test` | make, C11 compiler and pthreads | Selector, hybrid order, reservations, exhaustion, 16-thread storm and claim lifecycle tests |
| `make coverage` | same | Compare linear, dispersed, mixed and hybrid orders at all 1,004 starts |
| `sudo make netns` | Python 3, util-linux, iproute2, nftables, namespace privileges | Stock Linux SNAT conflict, control and destination reuse, entirely on loopback in a fresh namespace |
| `sudo make kmod-netns` | Same + loaded `mape_snat.ko` (skips cleanly if absent) | Netns policy control (`tools/mape-snat-ctl.py`), cross-block SNAT, concurrency and exhaustion tests |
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
