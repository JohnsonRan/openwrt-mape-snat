# Feasibility: preselect, then set up NAT exactly once

## The allocation boundary

A single `nf_nat_range2` describes a contiguous interval, not an arbitrary
port set. Its endpoints must never span a reserved gap. In both upstream
[Linux 6.12](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nf_nat_core.c#L707-L849)
and [stable 6.18.67](https://github.com/gregkh/linux/blob/v6.18.67/net/netfilter/nf_nat_core.c#L689-L832),
`get_unique_tuple()` and the protocol-specific search are internal.
`nf_nat_setup_info()` checks for a prior NAT mapping, can alter the reply
tuple and marks setup done. It is **not** a try-and-undo allocator. Calling it
again for the next block on the same connection is not a fallback strategy.

A prospective GPL component can instead:

1. Match only new eligible IPv4 TCP/UDP source-NAT traffic in a dedicated
   policy. Take an immutable snapshot of assigned ports minus reservations.
2. Copy the current reply tuple, retaining the remote endpoint after any DNAT.
   For each allowed candidate, substitute the public IPv4 and network-order
   port in the reply destination. Ask `nf_conntrack_tuple_taken()` with the
   current connection as the ignored entry. Never use a global busy-port
   bitmap: remote endpoint, protocol, namespace and conntrack zone matter.
3. On a free candidate, call `nf_nat_setup_info()` **once** with the public
   IPv4 and one exact port. Never expose an unassigned or reserved port, even
   on failure. No unbounded retry loop on a packet path.

This only checks a snapshot of the conntrack table. The
[confirmation path](https://github.com/gregkh/linux/blob/v6.18.67/net/netfilter/nf_conntrack_core.c#L1175-L1372)
can encounter clashes after lookup. Two CPUs can select the same free tuple
before either flow confirms. Lookup is not atomic reservation and does not
replicate all private NAT collision/eviction logic. A module-local lock
around lookup and setup would not cover later confirmation or other writers.

## Evidence

- **Stock kernel:** WSL Linux 7.3.8, nftables 1.1.6. In a private network
  namespace, prefill UDP port 1250, then start a two-slot `numgen inc` vmap
  selecting 1250 and 1252. With a different source but the same destination,
  the first send returned EPERM. The next flow reached the receiver on 1252.
  The original flow still used 1250 and another destination could reuse it.
  This is a deliberately constructed equal-weight case, not a loss rate.
- **Selector model:** 63 blocks starting at 1248, step 1024, width 16.
  Remove 1248, 1249, 1251 and 1253. A serial full scan can fill all 1,004
  legal slots, but two lookups before marking the first one used tie.
  A budget of 32 can miss the only free candidate at index 32.
- **Compile probe:** WSL x86-64 7.3.8 headers and Module.symvers exposed
  `nf_conntrack_tuple_taken` (GPL) and `nf_nat_setup_info`. Modpost and the
  final undefined-symbol checks passed. The kernel was built with Clang 23;
  local Clang 21 needed a temporary compiler wrapper substituting
  `-fms-extensions` for the unsupported `-fms-anonymous-structs`. BTF was
  skipped without vmlinux. This is a source/interface check only, **not**
  proof of binary compatibility or target OpenWrt exports. No module loaded.

### Cost of linear search

`make coverage` uses a fixed snapshot for each row, one search from each
possible start. With 904 of 1,004 slots occupied:

| Placement | Budget | Misses out of 1,004 | Mean probes |
|---|---:|---:|---:|
| Contiguous occupied indices | 32 | 873 | 28.45 |
| Contiguous occupied indices | 1,004 | 0 | 408.43 |
| Evenly spread occupancy | 32 | 0 | 5.52 |

This is not a traffic trace or a comparison against the weighted backend.
The initial 32-candidate budget is a counterexample, not a recommendation.
### Dispersed vs. interleaved walks

`make coverage` enumerates the same starts for all four policies. Linear
uses step 1. Dispersed uses a coprime step near 0.618 times the set size
(619 for 1,004). Mixed chooses one of 16 coprime steps by start index.
Hybrid interleaves offsets 0..15 with the dispersed order, omitting
duplicates. Every order is checked to be a permutation. Hybrid and mixed
are benchmark models, not kernel packet paths.

Misses after 32 probes with 904 occupied slots, out of 1,004 starts:

| Occupancy pattern | Linear | Dispersed | Mixed | Hybrid |
|---|---:|---:|---:|---:|
| Contiguous | 873 | 0 | 0 | 0 |
| Spread | 0 | 0 | 79 | 0 |
| Contiguous in step-619 order | 0 | 873 | 57 | 0 |

Hybrid consumed 10.13, 7.49 and 11.21 mean probes respectively. With only
10 slots free it **missed** 819, 708 and 837 starts. A fixed 32-probe
budget cannot guarantee success. These are search misses, not packet drops.
Prototype a small precomputed hybrid prefix next; do not allocate or sort
port vectors per packet.

### Simultaneous lookups

`tests/concurrent.c` starts 16 pthreads behind a barrier. They see a frozen
confirmed set and retain any pending claims until all threads finish. It
models one reply-tuple domain, **not** Linux conntrack internals. With slots
`(i * 619) % 1004` occupied for `i = 0..12`, ticket 0 and ticket 15 both
reach index 15 because `13 * 619 % 1004 == 15`.

| Policy | Unique choices | Duplicate choices |
|---|---:|---:|
| Identical start | 1 | 15 |
| Atomic ticket for start only | 15 | 1 |
| Ticket + atomic pending claim | 16 | 0 |

A temporary claim protects only cooperating writers. A production design
needs bounded memory, keys including namespace, zone, protocol, remote
endpoint and translated endpoint, and a release point after confirmation
or abort. A per-port global lock would block legal reuse for unrelated peers;
releasing on return from NAT setup reopens the race. A timer alone cannot
prove confirmation. Until that lifecycle is demonstrated, do not treat the
model as an atomic conntrack allocator.

### Kernel module prototype (`mape_snat.ko`)

`kernel/mape_snat.c` implements a per-netns prototype using:

- **NAT hook integration:** Registers via `nf_nat_ipv4_register_fn` on
  `NF_INET_POST_ROUTING` at priority `NF_IP_PRI_NAT_SRC - 10` (ahead of `fw4`
  `srcnat`). Policies match by egress `ifindex`; unmatched interfaces return
  `NF_ACCEPT` untouched so `pppoe-wan` / other interfaces fall through to `fw4`.
  TCP, UDP and ICMP echo requests select an available assigned port via
  `mape_build_hybrid_order()` / `mape_select_order()` (default budget 64) and
  call `nf_nat_setup_info()` once with an exact single-port `nf_nat_range2`.
- **Bounded pending-claim lifecycle:** A per-netns 128-bucket × 8-way table
  (`kvzalloc`, per-bucket spinlock) keyed by `(netns/table, zone_id, proto,
  remote_ip, remote_port, public_ip, public_port)` prevents concurrent flows
  from selecting the same unconfirmed port for the same endpoint. Each active
  slot holds a `nf_conn` reference (`nf_conntrack_get`) and retires lazily on
  bucket access or via a bounded `delayed_work` reaper whenever
  `nf_ct_is_confirmed(ct)`, `nf_ct_is_dying(ct)`, `ct->ct_general.use <= 1`
  (dropped before confirm), or the 250 ms TTL expires. Held `ct` references are
  always dropped with `nf_ct_put()` **outside** the bucket spinlock.
- **Dekker-linearizable confirm-vs-retire barrier:** `mape_try_claim_port()`
  checks `nf_conntrack_tuple_taken()`, acquires a pending claim, and immediately
  rechecks `nf_conntrack_tuple_taken()` before accepting the candidate. If a
  racing CPU confirmed the tuple after the initial lookup and its stale claim
  was retired, the post-claim recheck catches the confirmed entry, releases the
  new claim and advances to the next port.
- **Control plane & teardown:** `tools/mape-snat-ctl.py` drives the `mape_snat`
  Generic Netlink family (`GENL_ADMIN_PERM` for `SET_POLICY` / `DEL_POLICY`,
  supporting atomic RCU policy replacement, `GET_POLICY` dump and `GET_STATS`).
  `NETDEV_UNREGISTER` unlinks stale `ifindex` policies via `kvfree_rcu` without
  blocking rtnl; `mape_net_exit` unregisters the NAT hook, runs
  `synchronize_rcu()`, cancels the reaper and drains every remaining claim ref
  before `nf_ct_netns_put()`.

### Userspace lifecycle verification (`claim-lifecycle`)

`tests/claim_lifecycle.c` verifies the exact pending-claim state machine under
pthreads (`-std=c11 -Wall -Wextra -Werror -UNDEBUG`):

- 16-thread claim storm with delayed confirm produces zero duplicate tuples and
  zero leaked `ct` references.
- Deterministic confirm-vs-retire race test forces a racing thread past Step 1
  before confirmation and verifies the Step 3 recheck catches the newly
  confirmed tuple and selects an alternate port.
- Immediate reclamation on `refcount <= 1` (aborted unconfirmed flow),
  `dying == 1`, 250 ms TTL expiry, graceful bucket-overflow degradation, and
  100% reference cleanup on teardown drain.

### Live disposable KVM VM verification (`make vm-test`)

`tools/run-vm-test.sh` builds `mape_probe.ko` and `mape_snat.ko` against a
disposable 4-vCPU KVM Linux **6.18.67** kernel (`CONFIG_PROVE_LOCKING=y`,
`CONFIG_LOCKDEP=y`, `CONFIG_PROVE_RCU=y`, `CONFIG_DEBUG_ATOMIC_SLEEP=y`,
`CONFIG_DEBUG_LIST=y`) and executes `tests/kmod_netns.py` across three isolated
network namespaces (`ns_lan` → `ns_router` → `ns_wan`):

- `insmod mape_probe.ko` fails with `-EOPNOTSUPP` as designed; `insmod mape_snat.ko`
  succeeds.
- **Coexistence & preemption:** An nftables `srcnat` rule on `veth-mape`
  (`192.0.2.254`) is preempted cleanly by `mape_snat` (`192.0.2.1` + allowed port
  set), while `veth-bypass` falls through untouched to nftables (`203.0.113.99`).
- **Concurrency & hot policy replacement:** 32-way concurrent UDP flows and
  16-way concurrent TCP connections all receive distinct legal ports; atomically
  replacing the policy (`1250-1252` minus reserved `1251`) keeps established TCP
  connections working unchanged.
- **ICMP, exhaustion & reuse:** 4 ICMP Echo requests pass end-to-end with
  SNAT'd IDs inside the legal pool and restored original IDs on reply; after
  filling `{1250, 1252}` to one destination, a 3rd flow drops cleanly without
  leaking `1251` or falling through to nftables, while a 4th flow to another
  destination reuses `{1250, 1252}`.
- **Cleanup & reload:** `ip link del veth-mape` triggers `NETDEV_UNREGISTER`
  policy cleanup, the background reaper drains `active_claims` to `0`
  (`selected: 55, icmp_mapped: 4, exhausted: 1, claims_reaped: 55`), two
  back-to-back multi-netns runs and `rmmod` → `insmod` → `rmmod` complete with
  **zero** `dmesg` warnings, LOCKDEP splats, RCU stalls or refcount errors.

### Target status

- **Filogic 6.18.67 SDK (GCC 15.3.0, AArch64 ELF)** and **WSL Linux 7.3.8
  (Clang 21 wrapper, x86-64 ELF):** `mape_probe.ko` and `mape_snat.ko` compile
  and pass modpost undefined-symbol checks (`nf_conntrack_tuple_taken`,
  `nf_nat_setup_info`, `nf_nat_ipv4_register_fn`, `nf_nat_ipv4_unregister_fn`,
  `nf_ct_netns_get`, `nf_ct_netns_put`, `genl_register_family`,
  `register_pernet_subsys`).
- **Remaining gap:** The live KVM VM exercises x86_64 virtual interfaces without
  hardware flow offloading, `map-e` ipip6 encapsulation, or an OpenWrt router
  target. Measure real throughput, CPU and flow-offload interaction on a
  disposable ARM64 target kernel before OpenWrt packaging.
