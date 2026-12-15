# OpenWrt integration gate

There is deliberately no installable OpenWrt package (`kmod-*`) yet. `mape_probe.ko`
returns `-EOPNOTSUPP` from init; `mape_snat.ko` is a compilable prototype whose
runtime behavior has not yet been exercised on a live target kernel.

## Reproducing the SDK build

On a Linux filesystem, point `SDK` at an extracted mediatek/filogic SDK and
run from this repository:

```sh
export SDK=/absolute/path/to/sdk
export STAGING_DIR=$(echo "$SDK"/staging_dir/target-aarch64*)
export PATH=$(echo "$SDK"/staging_dir/toolchain-*/bin):$PATH
KDIR=$(echo "$SDK"/build_dir/target-*/linux-mediatek_filogic/linux-6.18.67)
make ARCH=arm64 CROSS_COMPILE=aarch64-openwrt-linux- KDIR="$KDIR" probe
file build/probe/mape_probe.ko build/probe/mape_snat.ko
```

Verified with the official snapshot SDK r39407-e526d44ff3, GCC 15.3.0,
archive SHA256 `3a1efb44d97a6d438aab87d20297e8e5a99c8be9361f5964143267c276918036`.
Modpost resolved all required symbols for both `mape_probe.ko` and `mape_snat.ko`,
and both outputs were AArch64 ELF. This SDK sets `CONFIG_MODULE_STRIPPED=y`; its
headers discard `MODULE_DESCRIPTION` and modpost warns that the description is
missing. This is not the exact custom firmware build, and neither module was loaded.

## Deployment gate

Before adding an OpenWrt package, build against the **configured kernel build tree**
for the intended firmware, including its `Module.symvers`, architecture, compiler
and patches. A LuCI-only SDK or a version string is insufficient. Inspect
symbol trimming and actual export availability. Keep this an optional backend:
if capability checks fail **before** installing a ruleset, retain the existing
weighted nftables rules. Do not switch backends mid-flow or flush conntrack.

The prototype uses a per-netns `nf_nat_ipv4_register_fn` hook at priority
`NF_IP_PRI_NAT_SRC - 10` (ahead of `fw4` masquerade/SNAT, passing non-MAP-E
egress interfaces through untouched) and a Generic Netlink API (`mape_snat`,
driven by `tools/mape-snat-ctl.py`) supporting atomic per-`ifindex` policy
replacement and clean deletion. Runtime testing on a disposable Linux 6.18+ / VM
kernel (`sudo make kmod-netns`) is required before packaging.
