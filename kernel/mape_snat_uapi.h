/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MAPE_SNAT_UAPI_H
#define MAPE_SNAT_UAPI_H

#define MAPE_SNAT_GENL_NAME "mape_snat"
#define MAPE_SNAT_GENL_VERSION 1

#define MAPE_SNAT_FAST_PROBES 64
#define MAPE_SNAT_DEFAULT_BUDGET 1024
#define MAPE_SNAT_HYBRID_NEAR 16
#define MAPE_SNAT_BITMAP_BYTES 8192
#define MAPE_POLICY_F_EIM_UDP (1u << 0)
/* Bit 1 was TCP-only ECMP in 0.4.x; use bit 2 so mixed versions fail closed. */
#define MAPE_POLICY_F_ECMP (1u << 2)
#define MAPE_POLICY_FLAGS_MASK (MAPE_POLICY_F_EIM_UDP | MAPE_POLICY_F_ECMP)

/* Byte-oriented wire format; independent of word size and endianness. */
static inline void mape_port_set(unsigned char *bits, unsigned int port)
{
	bits[port >> 3] |= 1u << (port & 7);
}

static inline int mape_port_test(const unsigned char *bits, unsigned int port)
{
	return !!(bits[port >> 3] & (1u << (port & 7)));
}

enum mape_snat_cmd {
	MAPE_CMD_UNSPEC,
	MAPE_CMD_SET_POLICY,
	MAPE_CMD_DEL_POLICY,
	MAPE_CMD_GET_POLICY,
	MAPE_CMD_GET_POLICY_DETAIL,
	MAPE_CMD_GET_STATS,
	MAPE_CMD_DUMP_ECMP,
	__MAPE_CMD_MAX,
};

#define MAPE_CMD_MAX (__MAPE_CMD_MAX - 1)

enum mape_snat_attr {
	MAPE_ATTR_UNSPEC,
	MAPE_ATTR_PAD,
	/* Policy selector: exactly one of these. */
	MAPE_ATTR_IFINDEX,		/* u32: netdevice ifindex */
	MAPE_ATTR_IFNAME,		/* nul-terminated string: netdevice name */
	/* Policy. */
	MAPE_ATTR_PUBLIC_IP,		/* u32 (__be32): public IPv4 address */
	MAPE_ATTR_PORT_BITMAP,		/* 8192 bytes; bit 0 must be clear */
	MAPE_ATTR_BUDGET,		/* u32: max candidate probes per flow */
	MAPE_ATTR_FLAGS,		/* u32: policy feature bitmask (MAPE_POLICY_F_*) */
	MAPE_ATTR_PORT_COUNT,		/* u32, reply: number of active ports */
	MAPE_ATTR_STRIDE,		/* u32, reply: coprime dispersed stride */
	/* Statistics (u64, reply). */
	MAPE_ATTR_STAT_SELECTED,	/* successful NAT mappings */
	MAPE_ATTR_STAT_PENDING_HITS,	/* skipped pending claims */
	MAPE_ATTR_STAT_RECHECK_HITS,	/* skipped post-claim races */
	MAPE_ATTR_STAT_EXHAUSTED,	/* full port set exhausted */
	MAPE_ATTR_STAT_BUDGET_MISS,	/* probe budget exhausted */
	MAPE_ATTR_STAT_CLAIM_OVERFLOW,	/* candidate skipped: bucket full */
	MAPE_ATTR_STAT_CLAIMS_REAPED,	/* background/stale reaps */
	MAPE_ATTR_STAT_NAT_FAIL,	/* nf_nat_setup_info failures */
	MAPE_ATTR_STAT_ICMP_MAPPED,	/* mapped ICMP packets */
	MAPE_ATTR_STAT_ACTIVE_CLAIMS,	/* live entries in claim table */
	MAPE_ATTR_STAT_EXTENDED,	/* searches continued after fast probes */
	MAPE_ATTR_STAT_HOOK_REGISTERED,	/* NAT hook currently registered */
	MAPE_ATTR_STAT_EIM_HITS,	/* UDP flows mapped via cached EIM port */
	MAPE_ATTR_STAT_EIM_MISSES,	/* UDP flows without a reusable EIM port */
	MAPE_ATTR_STAT_EIM_CONFLICTS,	/* cached EIM port busy for this 5-tuple */
	MAPE_ATTR_STAT_EIM_ACTIVE,	/* live entries in EIM table */
	MAPE_ATTR_STAT_EIM_EVICTIONS,	/* EIM slots evicted on bucket full */
	MAPE_ATTR_STAT_ECMP_HITS,	/* flows mapped via preferred ECMP port */
	MAPE_ATTR_STAT_ECMP_EXPLORES,	/* tracked flows exploring random port */
	MAPE_ATTR_STAT_ECMP_FALLBACKS,	/* preferred ECMP ports busy/reserved */
	MAPE_ATTR_STAT_ECMP_SAMPLES,	/* valid RTT samples recorded */
	MAPE_ATTR_STAT_ECMP_TIMEOUTS,	/* in-flight probes timed out */
	MAPE_ATTR_STAT_ECMP_DSTS_ACTIVE,/* live tracked ECMP destinations */
	/* ECMP table dump (reply). */
	MAPE_ATTR_ECMP_PROTO,		/* u8: IPPROTO_TCP or IPPROTO_UDP */
	MAPE_ATTR_ECMP_DST_IP,		/* u32 (__be32): remote IPv4 address */
	MAPE_ATTR_ECMP_DST_PORT,	/* u16: remote port (host order) */
	MAPE_ATTR_ECMP_BASELINE_US,	/* u32: explore EWMA RTT (~us) */
	MAPE_ATTR_ECMP_BEST_US,		/* u32: best fresh port score (~us) */
	MAPE_ATTR_ECMP_BEST_PORT,	/* u16: best fresh MAP-E port (host order) */
	MAPE_ATTR_ECMP_PORT_COUNT,	/* u32: fresh ports tracked for target */
	MAPE_ATTR_ECMP_HITS,		/* u64: ECMP hits for this target */
	__MAPE_ATTR_MAX,
};

#define MAPE_ATTR_MAX (__MAPE_ATTR_MAX - 1)

#endif
