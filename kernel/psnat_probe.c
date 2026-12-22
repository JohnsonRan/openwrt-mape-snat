// SPDX-License-Identifier: GPL-2.0-only
// Build-only: check type compatibility and exported symbols via modpost.
#include <linux/module.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_nat.h>
#include "selector.h"

struct candidate {
	struct nf_conn *ct;
	struct nf_conntrack_tuple reply;
};

static int busy(unsigned short port, void *ctx)
{
	struct candidate *c = ctx;

	c->reply.dst.u.all = htons(port);
	return nf_conntrack_tuple_taken(&c->reply, c->ct);
}

/* Never called. Keep references in the object so modpost must resolve them.
 * For TCP/UDP SNAT, reply.src is already the remote (post-DNAT) endpoint.
 * The candidate public address and port belong in reply.dst.
 */
static noinline __used unsigned int
probe_snat(struct nf_conn *ct, __be32 public_ip, const unsigned short *ports,
	   unsigned int count, unsigned int start, unsigned int step)
{
	struct candidate c = {
		.ct = ct,
		.reply = ct->tuplehash[IP_CT_DIR_REPLY].tuple,
	};
	struct nf_nat_range2 range = {
		.flags = NF_NAT_RANGE_MAP_IPS | NF_NAT_RANGE_PROTO_SPECIFIED,
	};
	unsigned short port;

	if (nf_ct_l3num(ct) != NFPROTO_IPV4 ||
	    (nf_ct_protonum(ct) != IPPROTO_TCP && nf_ct_protonum(ct) != IPPROTO_UDP) ||
	    nf_ct_is_confirmed(ct) || nf_nat_initialized(ct, NF_NAT_MANIP_SRC))
		return NF_DROP;

	c.reply.dst.u3.ip = public_ip;
	if (psnat_select(ports, count, start, step, 32, busy, &c, &port) != PSNAT_FOUND)
		return NF_DROP;

	range.min_addr.ip = range.max_addr.ip = public_ip;
	range.min_proto.all = range.max_proto.all = htons(port);
	return nf_nat_setup_info(ct, &range, NF_NAT_MANIP_SRC);
}

static int __init probe_init(void)
{
	return -EOPNOTSUPP;
}
module_init(probe_init);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("MAP-E SNAT compile and symbol probe only");
