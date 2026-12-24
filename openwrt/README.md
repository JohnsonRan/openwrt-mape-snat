# OpenWrt Packaging & Integration

This repository provides two OpenWrt package directories discovered automatically
by OpenWrt's package scanner (`SCAN_DEPTH=5`) when cloned into `package/`:

- [openwrt/psnat/Makefile](psnat/Makefile):
  - `kmod-psnat` (`KernelPackage/psnat`): builds and auto-loads `psnat.ko` (depends on `+kmod-nf-conntrack +kmod-nf-nat`).
  - `psnat-ctl` (`Package/psnat-ctl`): builds the zero-dependency C11 `/usr/sbin/psnat-ctl` Generic Netlink CLI (depends on `+kmod-psnat`, no Python or `libnl` required).
  - `psnat` (`Package/psnat`): installs `/etc/config/psnat`, `/etc/init.d/psnat`, `/etc/hotplug.d/iface/95-psnat`, and `/usr/sbin/psnat-sync` for standalone PPPoE, DHCP, static WAN, and bypass-router deployments (depends on `+psnat-ctl`).
- [openwrt/luci-app-psnat/Makefile](luci-app-psnat/Makefile):
  - `luci-app-psnat`: LuCI web UI under **Network → PSNAT** for managing policies and viewing live SNAT/EIM/ECMP kernel statistics and tracked ECMP destinations (depends on `+psnat`).

## Building in an OpenWrt buildroot (e.g. TR3000 SNAPSHOT / OpenWrt 24.10+)

Clone this repository directly into your OpenWrt buildroot `package/` directory:

```sh
git clone https://github.com/JohnsonRan/openwrt-psnat.git package/openwrt-psnat
```

Select packages in `.config`:

- For `luci-app-jp-ipoe` (MAP-E kernel backend only):
  ```text
  CONFIG_PACKAGE_psnat-ctl=y
  ```
- For standalone PPPoE / DHCP / bypass-router usage with LuCI:
  ```text
  CONFIG_PACKAGE_luci-app-psnat=y
  ```
  (Selecting `luci-app-psnat` automatically selects `psnat`, `psnat-ctl`, and `kmod-psnat`.)

## Standalone UCI configuration examples (`/etc/config/psnat`)

### PPPoE or DHCP WAN

```uci
config globals 'globals'
	option enabled '1'

config policy 'wan'
	option enabled '1'
	option interface 'wan'
	option masquerade '1'
	option ecmp '1'
	option eim_udp '0'
	option eif_udp '0'
```

For UDP Full Cone, enable both `eim_udp` and `eif_udp` on the WAN policy.
In LuCI, set **UDP NAT Type** to **Full Cone (EIM + EIF)**.
This lets any external endpoint reach active forwarded UDP mappings. Keep
`ecmp` enabled for PSNAT path selection. Apply the policy and test with a new
UDP socket. Existing connections keep their original translation. No separate
`nft_fullcone` module is required.

EIF needs a kernel built with `CONFIG_NF_CONNTRACK_LABELS`. `kmod-psnat` selects
it when it is built together with the firmware. `psnat-sync` checks for it, and
without it applies the policy with EIF off and logs an error.

While a policy uses EIF, `psnat-sync` writes a fw4 chain-post/forward include to
`/var/run/psnat-eif.nft` and reloads an active fw4. It removes the include when
EIF is disabled or the service stops. With fw4 automatic includes enabled, the
rule accepts new IPv4 UDP DNAT flows tagged by PSNAT after a successful EIF
lookup. It respects earlier firewall drops and does not change packet marks.
Reserve conntrack label **127** exclusively for PSNAT while EIF is in use.
Other rules assigning this label to UDP DNAT flows could also allow them
through, and PSNAT drops UDP to the router that carries it without a mapping.
Check the counter with `nft list chain inet fw4 forward`.
Disabling EIF stops new lookups without flushing existing conntrack entries.

#### Full Cone behind a transparent proxy

A transparent proxy takes over the UDP of LAN devices and sends it again from
its own sockets. Without further settings EIF skips that traffic, and NAT tests
show address and port-dependent filtering. List the service name of the proxy to
cover it, which is usually the name of its script in `/etc/init.d`:

```uci
config policy 'wan'
	option eim_udp '1'
	option eif_udp '1'
	list eif_service 'my-proxy'
```

In LuCI, use **Full Cone for Proxy Services** below the UDP NAT type.

- Only UDP that the proxy sends directly is covered. Behind a proxy node, that
  node decides the NAT type.
- The proxy has to pass on datagrams from unknown remote hosts.
- Any remote host can reach the UDP ports which the service has in use on this
  WAN. Sockets that only send DNS queries to port 53 and connected sockets stay
  closed, and so do all services that are not listed.
- A port is open for the socket that opened it. When that socket closes, or the
  service is taken off the list, remote hosts that used the port are cut off too.
- The service is recognized by its cgroup, `services/<name>`, so it may restart
  at any time. This needs cgroup v2, which OpenWrt enables by default except on
  devices with small flash. Without it, or if the list is too long for the kernel
  (255 bytes, with `services/` before each name), the policy applies without
  these services and logs an error.

For these services `psnat-sync` also writes `/var/run/psnat-eif-input.nft` and
links it into the input chain of the firewall zone that holds the WAN device, in
`/usr/share/nftables.d/chain-post/input_<zone>`. The rule comes after your own
rules of that zone. Check its counter with `nft list chain inet fw4 input_wan`.
The zone has to list the network or the device by name. A zone that matches it
only by a wildcard or a subnet is not found, which logs an error. After renaming
the zone or moving the WAN to another one, run `/etc/init.d/psnat reload`.

For UCI `proto 'pppoe'` interfaces, `/usr/sbin/psnat-sync` automatically detects
the underlying physical/VLAN device from `network.<iface>.device` and passes
`--ingress-dev` so UDP ECMP measurement works even with software flow offloading.

### Single-arm bypass router (`br-lan`)

```uci
config globals 'globals'
	option enabled '1'

config policy 'bypass'
	option enabled '1'
	option interface 'lan'
	option masquerade '1'
	option gateway_only '1'
	option ecmp '1'
	option eim_udp '0'
```

With `gateway_only '1'`, `kmod-psnat` processes only gateway-routed public IPv4
destinations (`rt_uses_gateway` and excluding RFC1918 / RFC6598 / link-local /
multicast ranges) and leaves local LAN traffic untouched. It automatically
attaches UDP ECMP ingress hooks to the bridge's underlying physical ports.

## Reproducing the standalone SDK kmod/probe build

On a Linux filesystem, point `SDK` at an extracted OpenWrt SDK (Linux 6.2+) and run:

```sh
export SDK=/absolute/path/to/sdk
export STAGING_DIR=$(echo "$SDK"/staging_dir/target-aarch64*)
export PATH=$(echo "$SDK"/staging_dir/toolchain-*/bin):$PATH
KDIR=$(echo "$SDK"/build_dir/target-*/linux-mediatek_filogic/linux-6.18.67)
make ARCH=arm64 CROSS_COMPILE=aarch64-openwrt-linux- KDIR="$KDIR" probe
file build/probe/psnat_probe.ko build/probe/psnat.ko
```

## Runtime notes

- Requires Linux 6.2 or newer (OpenWrt 24.10 / 25.12 / SNAPSHOT).
- Policy selectors: `PSNAT_ATTR_IFNAME` (`--ifname <dev>`) matches by netdevice name so policies can be installed before `netifd` brings up the device and survive tunnel/PPPoE recreation; `PSNAT_ATTR_IFINDEX` (`--iface <dev>`) tracks an existing interface index and auto-cleans on `NETDEV_UNREGISTER`.
- `psnat-sync` tracks only its own managed policies in `/var/run/psnat.managed` and will never interfere with policies installed by `luci-app-jp-ipoe`.
