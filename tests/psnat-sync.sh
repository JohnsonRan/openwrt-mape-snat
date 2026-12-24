#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Mocked POSIX shell regression tests for openwrt/psnat/files/psnat-sync.
set -eu

REPO_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
SYNC_SRC="$REPO_DIR/openwrt/psnat/files/psnat-sync"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

# Build a runnable copy of psnat-sync pointing at mock OpenWrt libs & state dir.
mkdir -p "$TMP/bin" "$TMP/lib/functions" "$TMP/run"

cat > "$TMP/lib/functions.sh" <<'EOF'
config_load() {
	[ -f "$MOCK_UCI_SH" ] || return 1
	. "$MOCK_UCI_SH"
}
config_get() {
	eval "$1=\"\${UCI_${2}_${3}:-$4}\""
}
config_get_bool() {
	local val
	eval "val=\"\${UCI_${2}_${3}:-$4}\""
	case "$val" in
		1|on|true|yes|enabled) eval "$1=1" ;;
		*) eval "$1=0" ;;
	esac
}
config_foreach() {
	local fn="$1" type="$2" sec
	for sec in $UCI_SECTIONS; do
		"$fn" "$sec"
	done
}
EOF

cat > "$TMP/lib/functions/network.sh" <<'EOF'
network_flush_cache() { :; }
network_get_device() {
	eval "local v=\"\${NET_DEV_${2}:-}\""
	[ -n "$v" ] || return 1
	eval "$1=\"\$v\""
	return 0
}
EOF

cat > "$TMP/bin/uci" <<'EOF'
#!/bin/sh
[ "$1" = "-q" ] && shift
[ "$1" = "get" ] && shift
key="$(printf '%s' "$1" | tr '.' '_')"
eval "val=\"\${UCI_RAW_${key}:-}\""
[ -n "$val" ] || exit 1
printf '%s\n' "$val"
EOF
chmod +x "$TMP/bin/uci"

cat > "$TMP/bin/psnat-ctl" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$MOCK_CTL_LOG"
case "$*" in
	"stats")
		[ "${MOCK_KMOD_LOADED:-1}" = 1 ] || exit 2
		echo "selected=0"
		exit 0
		;;
	"--json get")
		[ "${MOCK_KMOD_LOADED:-1}" = 1 ] || exit 2
		cat "$MOCK_LIVE_JSON"
		exit 0
		;;
	"set "*)
		[ "${MOCK_SET_FAIL:-0}" = 1 ] && { echo "simulated set failure" >&2; exit 1; }
		case "$*" in
			*--eif-cgroups*) [ "${MOCK_CGROUPS:-1}" = 1 ] || { echo "not supported" >&2; exit 1; } ;;
		esac
		dev=""
		prev=""
		for a in "$@"; do
			[ "$prev" = "--ifname" ] && dev="$a"
			prev="$a"
		done
		if ! grep -Fq "\"ifname\":\"$dev\"" "$MOCK_LIVE_JSON"; then
			printf '{"ifname":"%s"}\n' "$dev" >> "$MOCK_LIVE_JSON"
		fi
		exit 0
		;;
	"del "*)
		[ "${MOCK_DEL_FAIL:-0}" = 1 ] && exit 1
		dev=""
		prev=""
		for a in "$@"; do
			[ "$prev" = "--ifname" ] && dev="$a"
			prev="$a"
		done
		grep -Fv "\"ifname\":\"$dev\"" "$MOCK_LIVE_JSON" > "$MOCK_LIVE_JSON.tmp" || true
		mv "$MOCK_LIVE_JSON.tmp" "$MOCK_LIVE_JSON"
		exit 0
		;;
esac
exit 1
EOF
chmod +x "$TMP/bin/psnat-ctl"

# nft: "-c" probes label support, "list" reports whether fw4 is loaded.
cat > "$TMP/bin/nft" <<'EOF'
#!/bin/sh
case "$1" in
	-c) grep -Fq 'ct label 127' && [ "${MOCK_LABELS:-1}" = 1 ] ;;
	list) [ "${MOCK_FW4_LOADED:-1}" = 1 ] ;;
	*) exit 1 ;;
esac
EOF
cat > "$TMP/bin/fw4" <<'EOF'
#!/bin/sh
if [ "$*" = "-q device pppoe-wan" ]; then
	[ -n "${MOCK_ZONE-uplink}" ] || exit 1
	echo "${MOCK_ZONE-uplink}"
	exit 0
fi
printf '%s\n' "$*" >> "$MOCK_FW4_LOG"
[ "${MOCK_FW4_FAIL:-0}" = 0 ]
EOF
chmod +x "$TMP/bin/nft" "$TMP/bin/fw4"

sed -e "s|^\\. /lib/functions.sh|. $TMP/lib/functions.sh|" \
    -e "s|^\\. /lib/functions/network.sh|. $TMP/lib/functions/network.sh|" \
    -e "s|^STATE_DIR=\"/var/run\"|STATE_DIR=\"$TMP/run\"|" \
    -e "s|^EIF_TEMPLATE=.*|EIF_TEMPLATE=\"$REPO_DIR/openwrt/psnat/files/psnat-eif.nft\"|" \
    -e "s|^EIF_INPUT_TEMPLATE=.*|EIF_INPUT_TEMPLATE=\"$REPO_DIR/openwrt/psnat/files/psnat-eif-input.nft\"|" \
    -e "s|^NFT_CHAIN_POST=.*|NFT_CHAIN_POST=\"$TMP/chain-post\"|" \
    -e "s|^CGROUP_ROOT=.*|CGROUP_ROOT=\"$TMP/cgroup\"|" \
    -e "s|^SYS_NET=.*|SYS_NET=\"$TMP/net\"|" \
    "$SYNC_SRC" > "$TMP/psnat-sync"
chmod +x "$TMP/psnat-sync"

export PATH="$TMP/bin:$PATH"
export MOCK_UCI_SH="$TMP/uci.sh"
export MOCK_CTL_LOG="$TMP/ctl.log"
export MOCK_LIVE_JSON="$TMP/live.json"
export MOCK_FW4_LOG="$TMP/fw4.log"
: > "$MOCK_FW4_LOG"
: > "$MOCK_CTL_LOG"
: > "$MOCK_LIVE_JSON"

# Test 1: Missing 'enabled' defaults to enabled=1; PPPoE auto-detects ingress-dev;
# masquerade=1 ignores leftover stale public_ip.
cat > "$MOCK_UCI_SH" <<'EOF'
UCI_globals_enabled=1
UCI_SECTIONS="wan"
UCI_wan_interface="wan"
UCI_wan_masquerade="1"
UCI_wan_public_ip="198.51.100.99"
UCI_wan_ecmp="1"
NET_DEV_wan="pppoe-wan"
export UCI_RAW_network_wan_proto="pppoe"
export UCI_RAW_network_wan_device="eth0.2"
EOF
"$TMP/psnat-sync" apply || fail "test1-apply"
grep -Fq 'set --ifname pppoe-wan --masquerade --ecmp --ingress-dev eth0.2' "$MOCK_CTL_LOG" || fail "test1-cmd"
grep -Fxq 'pppoe-wan' "$TMP/run/psnat.managed" || fail "test1-state"
[ -f "$TMP/run/psnat.active" ] || fail "test1-active"
[ ! -e "$TMP/run/psnat-eif.nft" ] && [ ! -s "$MOCK_FW4_LOG" ] || fail "test1-fw4-touched"
echo "PASS: default enabled=1, PPPoE auto ingress-dev, masquerade ignores stale public_ip"

echo 'UCI_wan_eim_udp=1' >> "$MOCK_UCI_SH"
echo 'UCI_wan_eif_udp=1' >> "$MOCK_UCI_SH"
"$TMP/psnat-sync" apply || fail "test1-eif"
grep -Fq 'set --ifname pppoe-wan --masquerade --eim --eif --ecmp --ingress-dev eth0.2' "$MOCK_CTL_LOG" || fail "test1-eif-flags"
cmp -s "$REPO_DIR/openwrt/psnat/files/psnat-eif.nft" "$TMP/run/psnat-eif.nft" || fail "test1-eif-rule"
[ "$(grep -c 'reload' "$MOCK_FW4_LOG")" = 1 ] || fail "test1-eif-reload"
"$TMP/psnat-sync" apply || fail "test1-eif-refresh"
[ "$(grep -c 'reload' "$MOCK_FW4_LOG")" = 1 ] || fail "test1-eif-needless-reload"
echo "PASS: PPPoE applies UDP EIM, EIF and ECMP together"

# Test 1b: A kernel without conntrack labels must never get the fw4 rule, and
# the policy still applies. A failed fw4 reload must not leave the rule behind.
: > "$MOCK_CTL_LOG"
MOCK_LABELS=0 "$TMP/psnat-sync" apply 2>/dev/null || fail "test1b-apply"
grep -Fq 'set --ifname pppoe-wan --masquerade --eim --ecmp' "$MOCK_CTL_LOG" || fail "test1b-flags"
[ ! -e "$TMP/run/psnat-eif.nft" ] || fail "test1b-rule-remained"
[ "$(grep -c 'reload' "$MOCK_FW4_LOG")" = 2 ] || fail "test1b-reload"
MOCK_FW4_FAIL=1 "$TMP/psnat-sync" apply 2>/dev/null && fail "test1b-fw4-should-fail"
[ ! -e "$TMP/run/psnat-eif.nft" ] || fail "test1b-broken-rule-remained"
: > "$MOCK_FW4_LOG"
MOCK_FW4_LOADED=0 "$TMP/psnat-sync" apply || fail "test1b-fw4-stopped"
[ -e "$TMP/run/psnat-eif.nft" ] && [ ! -s "$MOCK_FW4_LOG" ] || fail "test1b-fw4-stopped-rule"
echo "PASS: EIF forward rule follows label support, policy state and fw4 state"

# Test 1c: Router services become cgroup paths, and the input rule is linked into
# the chain of whatever zone holds the device. Bad names never reach the kernel.
INPUT_RULE="$TMP/run/psnat-eif-input.nft"
INPUT_LINK="$TMP/chain-post/input_uplink/90-psnat-eif.nft"
echo 'UCI_wan_eif_service="nikki bad/../name sing-box"' >> "$MOCK_UCI_SH"
: > "$MOCK_CTL_LOG"
: > "$MOCK_FW4_LOG"
"$TMP/psnat-sync" apply 2>/dev/null || fail "test1c-no-cgroup2"
grep -Fq -- '--eif --ecmp' "$MOCK_CTL_LOG" && [ ! -e "$INPUT_RULE" ] || fail "test1c-cgroup2-required"
mkdir -p "$TMP/cgroup"
: > "$TMP/cgroup/cgroup.controllers"
MOCK_ZONE='' "$TMP/psnat-sync" apply 2>"$TMP/err" || fail "test1c-no-zone"
[ ! -e "$TMP/chain-post" ] || fail "test1c-linked-without-zone"
grep -Fq 'no firewall zone' "$TMP/err" && fail "test1c-error-before-device-is-up"
mkdir -p "$TMP/net/pppoe-wan"
MOCK_ZONE='' "$TMP/psnat-sync" apply 2>"$TMP/err" || fail "test1c-no-zone-up"
grep -Fq 'no firewall zone lists pppoe-wan' "$TMP/err" || fail "test1c-missing-zone-not-reported"
"$TMP/psnat-sync" apply 2>/dev/null || fail "test1c-apply"
grep -Eq -- '--eim --eif --ecmp .*--eif-cgroups services/nikki,services/sing-box$' "$MOCK_CTL_LOG" || fail "test1c-flags"
grep -Fq 'bad/' "$MOCK_CTL_LOG" && fail "test1c-invalid-name-passed"
[ "$(readlink "$INPUT_LINK")" = "$INPUT_RULE" ] || fail "test1c-link"
cmp -s "$REPO_DIR/openwrt/psnat/files/psnat-eif-input.nft" "$INPUT_LINK" || fail "test1c-rule"
[ "$(grep -c 'reload' "$MOCK_FW4_LOG")" = 2 ] || fail "test1c-reload"
"$TMP/psnat-sync" apply 2>/dev/null || fail "test1c-refresh"
[ "$(grep -c 'reload' "$MOCK_FW4_LOG")" = 2 ] || fail "test1c-needless-reload"
MOCK_SET_FAIL=1 "$TMP/psnat-sync" apply 2>/dev/null && fail "test1c-set-should-fail"
[ -e "$INPUT_RULE" ] || fail "test1c-lost-rule-of-preserved-policy"
: > "$MOCK_CTL_LOG"
MOCK_CGROUPS=0 "$TMP/psnat-sync" apply 2>"$TMP/err" || fail "test1c-fallback"
tail -n 1 "$MOCK_CTL_LOG" | grep -Fq -- '--eif --ecmp' || fail "test1c-fallback-policy"
tail -n 1 "$MOCK_CTL_LOG" | grep -Fq -- '--eif-cgroups' && fail "test1c-fallback-flags"
grep -Fq 'without EIF for router services (not supported)' "$TMP/err" || fail "test1c-fallback-not-reported"
[ ! -e "$INPUT_RULE" ] && [ -e "$TMP/run/psnat-eif.nft" ] || fail "test1c-fallback-rules"
# A policy that names the device is applied again when that device comes up.
rm -r "$TMP/chain-post"
echo 'UCI_wan_interface="" UCI_wan_device="pppoe-wan"' >> "$MOCK_UCI_SH"
: > "$MOCK_CTL_LOG"
"$TMP/psnat-sync" iface lan br-lan 2>/dev/null || fail "test1c-other-iface"
[ ! -s "$MOCK_CTL_LOG" ] || fail "test1c-other-iface-applied"
"$TMP/psnat-sync" iface wan pppoe-wan 2>/dev/null || fail "test1c-device-hotplug"
[ -e "$INPUT_LINK" ] || fail "test1c-device-hotplug-link"
echo 'UCI_wan_interface="wan" UCI_wan_device=""' >> "$MOCK_UCI_SH"
echo 'UCI_wan_eif_service=""' >> "$MOCK_UCI_SH"
"$TMP/psnat-sync" apply || fail "test1c-off"
[ ! -e "$INPUT_RULE" ] && [ -e "$TMP/run/psnat-eif.nft" ] || fail "test1c-off-rule"
echo "PASS: router services map to cgroups, open only the input chain of their zone, and never cost the policy"

# Test 2: Failed replacement MUST preserve existing managed policy and return nonzero.
: > "$MOCK_CTL_LOG"
MOCK_SET_FAIL=1 "$TMP/psnat-sync" apply && fail "test2-should-fail"
grep -Fq 'del --ifname pppoe-wan' "$MOCK_CTL_LOG" && fail "test2-deleted-working-policy"
grep -Fxq 'pppoe-wan' "$TMP/run/psnat.managed" || fail "test2-lost-ownership"
[ -e "$TMP/run/psnat-eif.nft" ] || fail "test2-lost-eif-rule"
echo "PASS: failed replacement preserves working managed policy and exits nonzero"

# Test 3: Refuse MAP-E map-* namespace, external ifname policies, and external ifindex policies;
# also verify unresolved device preserves previously managed working policy.
printf '{"ifname":"map-wan6mape"}\n{"ifname":"eth1"}\n{"ifindex":9,"iface":"eth2"}\n' >> "$MOCK_LIVE_JSON"
cat > "$MOCK_UCI_SH" <<'EOF'
UCI_globals_enabled=1
UCI_SECTIONS="wan badmap badext badidx"
UCI_wan_interface="wan"
UCI_wan_masquerade="1"
UCI_wan_ecmp="1"
UCI_badmap_device="map-wan6mape"
UCI_badmap_masquerade="1"
UCI_badext_device="eth1"
UCI_badext_masquerade="1"
UCI_badidx_device="eth2"
UCI_badidx_masquerade="1"
NET_DEV_wan="pppoe-wan"
EOF
: > "$MOCK_CTL_LOG"
"$TMP/psnat-sync" apply && fail "test3-should-fail"
grep -Fq 'set --ifname map-wan6mape' "$MOCK_CTL_LOG" && fail "test3-touched-mape"
grep -Fq 'set --ifname eth1' "$MOCK_CTL_LOG" && fail "test3-touched-external"
grep -Fq 'set --ifname eth2' "$MOCK_CTL_LOG" && fail "test3-touched-ifindex"
grep -Fxq 'pppoe-wan' "$TMP/run/psnat.managed" || fail "test3-lost-wan"
grep -Fxq 'eth1' "$TMP/run/psnat.managed" && fail "test3-stole-external"
grep -Fxq 'eth2' "$TMP/run/psnat.managed" && fail "test3-stole-ifindex"
echo "PASS: refuses map-* namespace, external ifname and external ifindex policies"

# Test 3b: Temporary device resolution failure must NOT delete working pppoe-wan policy.
cat > "$MOCK_UCI_SH" <<'EOF'
UCI_globals_enabled=1
UCI_SECTIONS="wan"
UCI_wan_interface="missing_iface"
UCI_wan_masquerade="1"
UCI_wan_ecmp="1"
EOF
: > "$MOCK_CTL_LOG"
"$TMP/psnat-sync" apply && fail "test3b-should-fail"
grep -Fq 'del --ifname pppoe-wan' "$MOCK_CTL_LOG" && fail "test3b-deleted-on-resolve-error"
grep -Fxq 'pppoe-wan' "$TMP/run/psnat.managed" || fail "test3b-lost-state"
echo "PASS: device resolution failure preserves previously managed working policy"

# Test 4: Stop removes only our managed policy and preserves external policies;
# failed delete retains ownership state; hotplug stays inert after stop.
: > "$MOCK_CTL_LOG"
MOCK_DEL_FAIL=1 "$TMP/psnat-sync" stop && fail "test4-del-fail-should-fail"
grep -Fxq 'pppoe-wan' "$TMP/run/psnat.managed" || fail "test4-forgot-failed-del"

: > "$MOCK_CTL_LOG"
"$TMP/psnat-sync" stop || fail "test4-stop"
[ ! -f "$TMP/run/psnat.managed" ] || fail "test4-state-remained"
[ ! -f "$TMP/run/psnat.active" ] || fail "test4-active-remained"
[ ! -e "$TMP/run/psnat-eif.nft" ] || fail "test4-eif-rule-remained"
grep -Fq '"ifname":"map-wan6mape"' "$MOCK_LIVE_JSON" || fail "test4-deleted-mape"
grep -Fq '"ifname":"eth1"' "$MOCK_LIVE_JSON" || fail "test4-deleted-external"
grep -Fq '"iface":"eth2"' "$MOCK_LIVE_JSON" || fail "test4-deleted-ifindex"
grep -Fq '"ifname":"pppoe-wan"' "$MOCK_LIVE_JSON" && fail "test4-left-wan"

# Hotplug after stop must not reinstall policies.
cat > "$MOCK_UCI_SH" <<'EOF'
UCI_globals_enabled=1
UCI_SECTIONS="wan"
UCI_wan_interface="wan"
UCI_wan_masquerade="1"
UCI_wan_ecmp="1"
NET_DEV_wan="pppoe-wan"
EOF
: > "$MOCK_CTL_LOG"
"$TMP/psnat-sync" iface wan || fail "test4-hotplug-after-stop"
[ ! -s "$MOCK_CTL_LOG" ] || fail "test4-hotplug-reinstalled-after-stop"
echo "PASS: stop removes only owned policies, retains state on delete failure, and gates hotplug"
