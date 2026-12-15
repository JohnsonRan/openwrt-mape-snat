# OpenWrt integration gate

There is deliberately no installable kmod yet. The probe returns
`-EOPNOTSUPP` from init; packaging it as a working driver would break setup.

## Reproducing the SDK probe

On a Linux filesystem, point `SDK` at an extracted mediatek/filogic SDK and
run from this repository:

```sh
export SDK=/absolute/path/to/sdk
export STAGING_DIR=$(echo "$SDK"/staging_dir/target-aarch64*)
export PATH=$(echo "$SDK"/staging_dir/toolchain-*/bin):$PATH
KDIR=$(echo "$SDK"/build_dir/target-*/linux-mediatek_filogic/linux-6.18.67)
make ARCH=arm64 CROSS_COMPILE=aarch64-openwrt-linux- KDIR="$KDIR" probe
file build/probe/mape_probe.ko
```

Verified with the official snapshot SDK r39407-e526d44ff3, GCC 15.3.0,
archive SHA256 `3a1efb44d97a6d438aab87d20297e8e5a99c8be9361f5964143267c276918036`.
Modpost resolved both symbols and the output was AArch64 ELF. This SDK
sets `CONFIG_MODULE_STRIPPED=y`; its headers discard MODULE_DESCRIPTION
and modpost warns that the description is missing. This is not the exact
custom firmware build. No probe was loaded.

## Deployment gate

Before adding a package, build against the **configured kernel build tree**
for the intended firmware, including its Module.symvers, architecture, compiler
and patches. A LuCI-only SDK or a version string is insufficient. Inspect
symbol trimming and actual export availability. Keep this an optional backend:
if capability checks fail **before** installing a ruleset, retain the existing
weighted nftables rules. Do not switch backends mid-flow or flush conntrack.

A future implementation needs a rule-scoped API (including namespace, egress,
IPv4, protocol, prevalidated ranges and explicit reservations), atomic policy
replacement and safe teardown. A custom nft expression would also need a
userspace rule encoder. Do not intercept unrelated postrouting traffic.
