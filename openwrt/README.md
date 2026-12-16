# OpenWrt Packaging & Integration

[openwrt/mape-snat/Makefile](mape-snat/Makefile) provides two OpenWrt packages:

- `kmod-mape-snat` (`KernelPackage/mape-snat`): builds and auto-loads `mape_snat.ko` (depends on `+kmod-nf-conntrack +kmod-nf-nat`).
- `mape-snat-ctl` (`Package/mape-snat-ctl`): builds the zero-dependency C11 `/usr/sbin/mape-snat-ctl` Generic Netlink CLI (depends on `+kmod-mape-snat`, no Python or `libnl` required).

## Building in an OpenWrt buildroot (e.g. TR3000 SNAPSHOT)

Clone this repository directly into your OpenWrt buildroot `package/` directory alongside `luci-app-jp-ipoe`:

```sh
git clone https://github.com/JohnsonRan/openwrt-mape-snat.git package/openwrt-mape-snat
```

Add to `.config` (selecting `mape-snat-ctl` automatically selects `kmod-mape-snat`):

```text
CONFIG_PACKAGE_mape-snat-ctl=y
```

OpenWrt's package scanner (`SCAN_DEPTH=5`) discovers `package/openwrt-mape-snat/openwrt/mape-snat/Makefile` automatically without editing existing feeds.

## Reproducing the standalone SDK kmod/probe build

On a Linux filesystem, point `SDK` at an extracted mediatek/filogic SDK and run from this repository:

```sh
export SDK=/absolute/path/to/sdk
export STAGING_DIR=$(echo "$SDK"/staging_dir/target-aarch64*)
export PATH=$(echo "$SDK"/staging_dir/toolchain-*/bin):$PATH
KDIR=$(echo "$SDK"/build_dir/target-*/linux-mediatek_filogic/linux-6.18.67)
make ARCH=arm64 CROSS_COMPILE=aarch64-openwrt-linux- KDIR="$KDIR" probe
file build/probe/mape_probe.ko build/probe/mape_snat.ko
```

The Filogic SDK sets `CONFIG_MODULE_STRIPPED=y`, which disables
`MODULE_DESCRIPTION` via `MODULE_INFO_STRIP`. Its modpost can warn about
missing descriptions even though both source files declare them.

## Architecture notes

- Kernel requirement: requires **Linux 6.2+** (OpenWrt 24.10+ / SNAPSHOT; OpenWrt 23.05 / Linux 5.15 is unsupported). The confirm-vs-retire race protection assumes conntrack hashes the tuple before setting `IPS_CONFIRMED` (present in Linux 6.18 and patched 6.6/6.12 stable releases).
- Hook priority: `nf_nat_ipv4_register_fn` runs at `NF_IP_PRI_NAT_SRC - 10` (`90`), ahead of OpenWrt `fw4` masquerade/SNAT (`100`) and behind `luci-app-jp-ipoe`'s nftables backend (`0`), enabling gap-free backend switching without flushing conntrack or dropping flows to `fw4`.
- Policy selectors: `MAPE_ATTR_IFNAME` (`--ifname map-<cfg>`) matches by netdevice name so policies can be installed before `netifd` brings up the `ip6_tnl` device and survive tunnel recreation; `MAPE_ATTR_IFINDEX` (`--iface <dev>`) tracks an existing interface index and auto-cleans on `NETDEV_UNREGISTER`.
- Runtime status: `mape_snat.ko` and `mape-snat-ctl` have passed x86_64 4-vCPU KVM Linux 6.18.67 (`LOCKDEP`) data-plane verification (`make vm-test`) and ARM64 Filogic 6.18.67 SDK `.apk` packaging. A prior build has positive router field feedback. Revalidate this build on the target with hardware/software flow offloading and NTT MAP-E traffic; keep `nft` available as a fallback.
