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
Compare dispersed, non-repeating traversal against linear probing before
choosing a budget. Track busy, budget, exhaustion and confirmation failures
separately. For validation, measure actual packet delivery and CPU under
concurrent connections, reservations, policy replacement and teardown on
a disposable target kernel. Only then consider packaging.
