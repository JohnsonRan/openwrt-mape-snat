# openwrt-mape-snat

Can an optional OpenWrt component choose a free MAP-E source port across
disjoint blocks **before** setting up SNAT? This is a local feasibility lab,
not an installable driver or a replacement for luci-app-jp-ipoe.

**Result so far:** A GPL compile probe resolves the two necessary APIs on
both WSL and the OpenWrt mediatek/filogic 6.18.67 SDK. Preselection can skip a visible collision but does
not reserve a tuple or guarantee delivery. Keep weighted nftables as the
production path. See [evidence and limits](docs/feasibility.md).

## Run on a Linux test host

| Command | Requirements | What runs |
|---|---|---|
| `make test` | make, C11 compiler and pthreads | Selector, reservations, exhaustion and 16-thread delayed-confirmation tests |
| `make coverage` | same | Compare linear, dispersed, mixed and hybrid orders at all 1,004 starts |
| `sudo make netns` | Python 3, util-linux, iproute2, nftables, namespace privileges | Stock Linux SNAT conflict, control and destination reuse, entirely on loopback in a fresh namespace |
| `make probe` | Matching kernel build tree, toolchain, nm | Compile, modpost and verify references; no insertion |
| `make clean` | make | Remove local build outputs |

For a kernel built with LLVM use `make LLVM=1 probe`. Override `KDIR` with
a configured kernel output tree if needed. Build on a Linux filesystem.
The probe has no hooks and intentionally refuses to load. Never install it
on a router. [OpenWrt prerequisites](openwrt/README.md).

## Scope

- The selector consumes a prevalidated, immutable vector of allowed ports.
  Port set calculation, forwarding reservations and lifecycle remain external.
- The kernel probe models IPv4 TCP/UDP only. The live kernel test uses UDP.
  No MAP tunnel, traffic offload, firewall reload or router is involved.
- No performance claim: probe counts are not throughput, CPU or packet loss.

License: GPL-2.0-only.
