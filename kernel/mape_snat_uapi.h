/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MAPE_SNAT_UAPI_H
#define MAPE_SNAT_UAPI_H

#define MAPE_SNAT_GENL_NAME "mape_snat"
#define MAPE_SNAT_GENL_VERSION 1

#define MAPE_SNAT_DEFAULT_BUDGET 64
#define MAPE_SNAT_HYBRID_NEAR 16

enum mape_snat_cmd {
	MAPE_CMD_UNSPEC,
	MAPE_CMD_SET_POLICY,
	MAPE_CMD_DEL_POLICY,
	MAPE_CMD_GET_POLICY,
	MAPE_CMD_GET_STATS,
	__MAPE_CMD_MAX,
};

#define MAPE_CMD_MAX (__MAPE_CMD_MAX - 1)

enum mape_snat_attr {
	MAPE_ATTR_UNSPEC,
	MAPE_ATTR_PAD,
	MAPE_ATTR_IFINDEX,		/* u32: netdevice ifindex */
	MAPE_ATTR_PUBLIC_IP,		/* u32 (__be32): public IPv4 address */
	MAPE_ATTR_PORTS,		/* binary: host-order u16 array */
	MAPE_ATTR_BUDGET,		/* u32: max candidate probes per flow */
	MAPE_ATTR_PORT_COUNT,		/* u32: number of active ports */
	MAPE_ATTR_STRIDE,		/* u32: coprime dispersed stride */
	MAPE_ATTR_STAT_SELECTED,	/* u64: successful NAT mappings */
	MAPE_ATTR_STAT_PENDING_HITS,	/* u64: skipped pending claims */
	MAPE_ATTR_STAT_RECHECK_HITS,	/* u64: skipped post-claim races */
	MAPE_ATTR_STAT_EXHAUSTED,	/* u64: full port set exhausted */
	MAPE_ATTR_STAT_BUDGET_MISS,	/* u64: probe budget exhausted */
	MAPE_ATTR_STAT_CLAIM_OVERFLOW,	/* u64: claim bucket full (unclaimed) */
	MAPE_ATTR_STAT_CLAIMS_REAPED,	/* u64: background/stale reaps */
	MAPE_ATTR_STAT_NAT_FAIL,	/* u64: nf_nat_setup_info failures */
	MAPE_ATTR_STAT_ICMP_MAPPED,	/* u64: mapped ICMP packets */
	MAPE_ATTR_STAT_ACTIVE_CLAIMS,	/* u64: live entries in claim table */
	MAPE_ATTR_IFNAME,		/* nul-terminated string: netdevice name */
	__MAPE_ATTR_MAX,
};

#define MAPE_ATTR_MAX (__MAPE_ATTR_MAX - 1)

#endif
