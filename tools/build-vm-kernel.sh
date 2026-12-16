#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build the disposable VM kernel that tools/run-vm-test.sh boots: virtme-ng
# defaults plus tools/vm-kernel.config, with bzImage and Module.symvers.
set -eu

REPO_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
VERSION="${VM_KERNEL_VERSION:-6.18.67}"
if [ -n "${VM_KERNEL_SHA256:-}" ]; then
	SHA256="$VM_KERNEL_SHA256"
elif [ "$VERSION" = "6.18.67" ]; then
	SHA256="5101aecb9198c8153f6915b5f5186333b8e5f01b7f19ae465f39c14dc3a0a54c"
else
	echo "ERROR: set VM_KERNEL_SHA256 for custom VM_KERNEL_VERSION=$VERSION" >&2
	exit 1
fi
ROOT="${VM_ROOT:-/root/.cache/openwrt-mape-snat/vm-$VERSION}"
KDIR="$ROOT/linux-$VERSION"
TARBALL="$ROOT/linux-$VERSION.tar.xz"
FRAGMENT="$REPO_DIR/tools/vm-kernel.config"

mkdir -p "$ROOT"
if [ ! -d "$KDIR" ]; then
	if [ ! -f "$TARBALL" ]; then
		curl -fsSL -o "$TARBALL.tmp" \
			"https://cdn.kernel.org/pub/linux/kernel/v${VERSION%%.*}.x/linux-$VERSION.tar.xz"
		printf '%s  %s\n' "$SHA256" "$TARBALL.tmp" | sha256sum -c -
		mv "$TARBALL.tmp" "$TARBALL"
	else
		printf '%s  %s\n' "$SHA256" "$TARBALL" | sha256sum -c -
	fi
	tar -C "$ROOT" -xf "$TARBALL"
fi

cd "$KDIR"
vng --kconfig --config "$FRAGMENT"
make olddefconfig >/dev/null

missing=0
for item in $(sed -n 's/^\(CONFIG_[A-Z0-9_]*\)=y$/\1/p' "$FRAGMENT"); do
	if ! grep -qx "$item=y" .config; then
		echo "ERROR: $item=y was dropped from the VM kernel .config" >&2
		missing=1
	fi
done
[ "$missing" = 0 ] || exit 1

make -j"$(nproc)" bzImage modules
test -f arch/x86/boot/bzImage
test -f Module.symvers

# VM_KERNEL_PRUNE=1 (CI cache): `make clean` keeps the config and what external
# module builds need; keep the boot image and symbol versions next to it.
if [ "${VM_KERNEL_PRUNE:-0}" = 1 ]; then
	cp arch/x86/boot/bzImage Module.symvers "$ROOT/"
	make clean
	rm -f "$TARBALL"
	mkdir -p arch/x86/boot
	mv "$ROOT/bzImage" arch/x86/boot/bzImage
	mv "$ROOT/Module.symvers" Module.symvers
fi
echo "VM kernel ready: $KDIR"
