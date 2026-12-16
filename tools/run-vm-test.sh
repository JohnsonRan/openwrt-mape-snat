#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build mape_probe.ko and mape_snat.ko against a disposable VM kernel, then
# run live kernel tests inside a 4-vCPU KVM virtme-ng VM (never on the host).
set -eu

REPO_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
VM_KDIR="${VM_KDIR:-/root/.cache/openwrt-mape-snat/vm-6.18.67/linux-6.18.67}"
STAGE="${VM_STAGE:-/root/.cache/openwrt-mape-snat/vm-stage}"
CPUS="${VM_CPUS:-4}"
MEM="${VM_MEM:-1G}"

if [ ! -f "$VM_KDIR/arch/x86/boot/bzImage" ] || [ ! -f "$VM_KDIR/Module.symvers" ]; then
	echo "ERROR: Disposable VM kernel not built at $VM_KDIR" >&2
	exit 1
fi

rm -rf -- "$STAGE"
mkdir -p "$STAGE/kernel" "$STAGE/tests" "$STAGE/tools"
cp "$REPO_DIR/Makefile" "$STAGE/"
cp "$REPO_DIR/kernel/Kbuild" "$REPO_DIR/kernel/mape_probe.c" \
   "$REPO_DIR/kernel/mape_snat.c" "$REPO_DIR/kernel/mape_snat_uapi.h" \
   "$REPO_DIR/kernel/selector.h" "$STAGE/kernel/"
cp "$REPO_DIR/tests/kmod_netns.py" "$STAGE/tests/"
cp "$REPO_DIR/tools/mape-snat-ctl.py" "$REPO_DIR/tools/mape-snat-ctl.c" "$STAGE/tools/"
# Optional: a luci-app-jp-ipoe checkout whose live backend-switch test also runs.
if [ -n "${JP_IPOE_DIR:-}" ]; then
	if ! grep -q '^CONFIG_NFT_NUMGEN=y' "$VM_KDIR/.config"; then
		echo "ERROR: jp-ipoe's weighted nft rules need CONFIG_NFT_NUMGEN=y in $VM_KDIR" >&2
		exit 1
	fi
	mkdir -p "$STAGE/jp-ipoe/tests" "$STAGE/jp-ipoe/root/usr/libexec"
	cp "$JP_IPOE_DIR/tests/snat-backend-switch.py" "$STAGE/jp-ipoe/tests/"
	cp "$JP_IPOE_DIR/root/usr/libexec/jp-ipoe-map-nft" "$STAGE/jp-ipoe/root/usr/libexec/"
fi

make -C "$STAGE" KDIR="$VM_KDIR" probe ctl

cat > "$STAGE/guest-test.sh" <<'EOF'
#!/bin/sh
set -eu

echo "=== GUEST KERNEL ==="
uname -a
nproc
dmesg -C

if insmod build/probe/mape_probe.ko 2>/dev/null; then
	echo "ERROR: mape_probe.ko unexpectedly succeeded insmod" >&2
	exit 1
fi
echo "PASS: mape_probe.ko rejected insmod with EOPNOTSUPP as designed"

insmod build/probe/mape_snat.ko
lsmod | grep -w mape_snat

export PYTHONDONTWRITEBYTECODE=1
echo "=== RUN 1: kmod_netns (Python CTL) ==="
python3 tests/kmod_netns.py
echo "=== RUN 2: kmod_netns (C mape-snat-ctl, netns exit/reinit) ==="
MAPE_SNAT_CTL="./build/mape-snat-ctl" python3 tests/kmod_netns.py
if [ -d jp-ipoe ]; then
	echo "=== RUN 3: jp-ipoe nft <-> kmod backend switch ==="
	REQUIRE_EIM=1 python3 jp-ipoe/tests/snat-backend-switch.py --ctl ./build/mape-snat-ctl
fi

rmmod mape_snat
insmod build/probe/mape_snat.ko
rmmod mape_snat
echo "PASS: rmmod -> insmod -> rmmod clean"

echo "=== DMESG CHECK ==="
if dmesg | grep -E 'BUG:|WARNING:|Call Trace:|Oops:|lockdep|possible .* locking deadlock|rcu_sched|refcount_t:|KASAN:'; then
	echo "ERROR: kernel diagnostic detected in dmesg" >&2
	exit 1
fi
echo "PASS: zero kernel warnings, lockdep splats, RCU stalls or refcount errors"
EOF
chmod +x "$STAGE/guest-test.sh"

vng --run "$VM_KDIR/arch/x86/boot/bzImage" \
	--cpus "$CPUS" \
	--memory "$MEM" \
	--force-9p \
	--cwd "$STAGE" \
	--exec "sh $STAGE/guest-test.sh"
