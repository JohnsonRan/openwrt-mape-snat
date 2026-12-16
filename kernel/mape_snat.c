// SPDX-License-Identifier: GPL-2.0-only
/* Cross-block MAP-E source NAT with bounded pending-claim tracking. */
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/errno.h>
#include <linux/icmp.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/jhash.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/notifier.h>
#include <linux/random.h>
#include <linux/ratelimit.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include <net/genetlink.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include <net/sock.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_conntrack_zones.h>
#include <net/netfilter/nf_nat.h>

#include "mape_snat_uapi.h"
#include "selector.h"

#define MAPE_CLAIM_BUCKETS		128
#define MAPE_CLAIM_WAYS			8
#define MAPE_EXTEND_BURST		16
#define MAPE_CLAIM_REAP_INTERVAL	(HZ / 2)

struct mape_policy {
	struct list_head list;
	struct rcu_head rcu;
	bool by_ifindex;
	int ifindex;
	bool auto_budget;
	struct ratelimit_state extend_limit;
	char ifname[IFNAMSIZ];
	__be32 public_ip;
	u32 count;
	u32 budget;
	u32 stride;
	atomic_t ticket;
	/* ports[0..count-1] followed by precomputed hybrid order[0..count-1]. */
	u16 data[];
};

struct mape_claim_key {
	__be32 remote_ip;
	__be32 public_ip;
	__be16 remote_port;
	__be16 public_port;
	u16 zone_id;
	u8 proto;
	u8 pad;
};

struct mape_claim_slot {
	struct mape_claim_key key;
	struct nf_conn *ct;
};

struct mape_claim_bucket {
	spinlock_t lock;
	struct mape_claim_slot slots[MAPE_CLAIM_WAYS];
};

struct mape_claim_table {
	u32 hash_seed;
	atomic_t active;
	struct mape_claim_bucket buckets[MAPE_CLAIM_BUCKETS];
};

struct mape_stats {
	atomic64_t selected;
	atomic64_t pending_hits;
	atomic64_t recheck_hits;
	atomic64_t exhausted;
	atomic64_t extended;
	atomic64_t budget_miss;
	atomic64_t claim_overflow;
	atomic64_t claims_reaped;
	atomic64_t nat_fail;
	atomic64_t icmp_mapped;
};

struct mape_net {
	struct mutex lock;
	struct list_head policies;
	struct net *net;
	struct work_struct unhook_work;
	unsigned int policy_count;
	/* Bumped under lock on every policy list change; never 0 (see dump). */
	unsigned int policy_gen;
	bool hook_registered;
	bool reap_stop;
	struct nf_hook_ops nat_hook;
	struct mape_claim_table *claims;
	struct delayed_work reaper;
	struct mape_stats stats;
};

static unsigned int mape_net_id __read_mostly;
static struct genl_family mape_snat_family;

static inline u32 mape_claim_hash(const struct mape_claim_table *claims,
				  const struct mape_claim_key *key)
{
	return jhash(key, sizeof(*key), claims->hash_seed) &
	       (MAPE_CLAIM_BUCKETS - 1);
}

static inline bool mape_claim_slot_stale(const struct mape_claim_slot *slot)
{
	struct nf_conn *ct = slot->ct;

	/* A queued packet may still confirm after an arbitrary delay. */
	return nf_ct_is_confirmed(ct) || nf_ct_is_dying(ct) ||
	       refcount_read(&ct->ct_general.use) <= 1;
}

static struct mape_claim_table *mape_claim_table_alloc(void)
{
	struct mape_claim_table *claims;
	unsigned int i;

	claims = kvzalloc(sizeof(*claims), GFP_KERNEL);
	if (!claims)
		return NULL;

	claims->hash_seed = get_random_u32();
	atomic_set(&claims->active, 0);
	for (i = 0; i < MAPE_CLAIM_BUCKETS; i++)
		spin_lock_init(&claims->buckets[i].lock);

	return claims;
}

static unsigned int mape_claim_sweep_bucket(struct mape_claim_table *claims,
					    struct mape_claim_bucket *bucket,
					    bool drain_all)
{
	struct nf_conn *to_put[MAPE_CLAIM_WAYS];
	unsigned int n_put = 0, i;

	spin_lock_bh(&bucket->lock);
	for (i = 0; i < MAPE_CLAIM_WAYS; i++) {
		struct mape_claim_slot *slot = &bucket->slots[i];

		if (!slot->ct)
			continue;
		if (drain_all || mape_claim_slot_stale(slot)) {
			to_put[n_put++] = slot->ct;
			slot->ct = NULL;
			atomic_dec(&claims->active);
		}
	}
	spin_unlock_bh(&bucket->lock);

	for (i = 0; i < n_put; i++)
		nf_ct_put(to_put[i]);

	return n_put;
}

static void mape_claim_table_drain(struct mape_net *mnet)
{
	struct mape_claim_table *claims = mnet->claims;
	unsigned int b, reaped = 0;

	if (!claims)
		return;

	for (b = 0; b < MAPE_CLAIM_BUCKETS; b++)
		reaped += mape_claim_sweep_bucket(claims, &claims->buckets[b],
						  true);

	if (reaped)
		atomic64_add(reaped, &mnet->stats.claims_reaped);
}

static void mape_claim_reaper(struct work_struct *work)
{
	struct mape_net *mnet = container_of(work, struct mape_net, reaper.work);
	struct mape_claim_table *claims = smp_load_acquire(&mnet->claims);
	unsigned int b, reaped = 0;

	if (!claims)
		return;

	for (b = 0; b < MAPE_CLAIM_BUCKETS; b++)
		reaped += mape_claim_sweep_bucket(claims, &claims->buckets[b],
						  false);

	if (reaped)
		atomic64_add(reaped, &mnet->stats.claims_reaped);

	if (!READ_ONCE(mnet->reap_stop) && atomic_read(&claims->active) > 0)
		schedule_delayed_work(&mnet->reaper, MAPE_CLAIM_REAP_INTERVAL);
}

static int mape_claim_acquire(struct mape_net *mnet,
			      const struct mape_claim_key *key,
			      struct nf_conn *ct)
{
	struct mape_claim_table *claims = smp_load_acquire(&mnet->claims);
	struct nf_conn *to_put[MAPE_CLAIM_WAYS];
	struct mape_claim_bucket *bucket;
	unsigned int n_put = 0, i;
	int free_idx = -1;
	bool conflict = false;

	if (unlikely(!claims))
		return -ENOSPC;

	bucket = &claims->buckets[mape_claim_hash(claims, key)];
	spin_lock_bh(&bucket->lock);
	for (i = 0; i < MAPE_CLAIM_WAYS; i++) {
		struct mape_claim_slot *slot = &bucket->slots[i];

		if (!slot->ct) {
			if (free_idx < 0)
				free_idx = (int)i;
			continue;
		}
		if (mape_claim_slot_stale(slot)) {
			to_put[n_put++] = slot->ct;
			slot->ct = NULL;
			atomic_dec(&claims->active);
			if (free_idx < 0)
				free_idx = (int)i;
			continue;
		}
		if (!memcmp(&slot->key, key, sizeof(*key))) {
			conflict = true;
			break;
		}
	}

	if (!conflict && free_idx >= 0) {
		struct mape_claim_slot *slot = &bucket->slots[free_idx];

		nf_conntrack_get(&ct->ct_general);
		slot->key = *key;
		slot->ct = ct;
		atomic_inc(&claims->active);
	}
	spin_unlock_bh(&bucket->lock);

	for (i = 0; i < n_put; i++)
		nf_ct_put(to_put[i]);
	if (n_put)
		atomic64_add(n_put, &mnet->stats.claims_reaped);

	if (conflict) {
		atomic64_inc(&mnet->stats.pending_hits);
		return -EEXIST;
	}

	/* Never select an unprotected tuple. Try the next candidate instead. */
	if (free_idx < 0) {
		atomic64_inc(&mnet->stats.claim_overflow);
		return -ENOSPC;
	}

	if (!READ_ONCE(mnet->reap_stop) && !delayed_work_pending(&mnet->reaper))
		schedule_delayed_work(&mnet->reaper, MAPE_CLAIM_REAP_INTERVAL);

	return 0;
}

static void mape_claim_release(struct mape_net *mnet,
			       const struct mape_claim_key *key,
			       struct nf_conn *ct)
{
	struct mape_claim_table *claims = smp_load_acquire(&mnet->claims);
	struct mape_claim_bucket *bucket;
	struct nf_conn *to_put = NULL;
	unsigned int i;

	if (!claims)
		return;

	bucket = &claims->buckets[mape_claim_hash(claims, key)];
	spin_lock_bh(&bucket->lock);
	for (i = 0; i < MAPE_CLAIM_WAYS; i++) {
		struct mape_claim_slot *slot = &bucket->slots[i];

		if (slot->ct == ct && !memcmp(&slot->key, key, sizeof(*key))) {
			to_put = slot->ct;
			slot->ct = NULL;
			atomic_dec(&claims->active);
			break;
		}
	}
	spin_unlock_bh(&bucket->lock);

	if (to_put)
		nf_ct_put(to_put);
}

struct mape_candidate_ctx {
	struct mape_net *mnet;
	const struct mape_policy *pol;
	struct nf_conn *ct;
	struct nf_conntrack_tuple reply;
	struct mape_claim_key claimed_key;
	u16 zone_id;
	u8 proto;
	bool is_icmp_echo;
};

/* Check confirmed conntrack first, then claim a pending slot, then recheck
 * confirmed conntrack so confirm-vs-retire races cannot duplicate a tuple.
 */
static int mape_try_claim_port(unsigned short port, void *data)
{
	struct mape_candidate_ctx *c = data;
	struct mape_claim_key key;

	c->reply.dst.u3.ip = c->pol->public_ip;
	if (c->is_icmp_echo)
		c->reply.src.u.icmp.id = htons(port);
	else
		c->reply.dst.u.all = htons(port);

	if (nf_conntrack_tuple_taken(&c->reply, c->ct))
		return 1;

	memset(&key, 0, sizeof(key));
	key.remote_ip = c->reply.src.u3.ip;
	key.public_ip = c->pol->public_ip;
	key.remote_port = c->is_icmp_echo ? 0 : c->reply.src.u.all;
	key.public_port = htons(port);
	key.zone_id = c->zone_id;
	key.proto = c->proto;

	if (mape_claim_acquire(c->mnet, &key, c->ct))
		return 1;

	if (nf_conntrack_tuple_taken(&c->reply, c->ct)) {
		atomic64_inc(&c->mnet->stats.recheck_hits);
		mape_claim_release(c->mnet, &key, c->ct);
		return 1;
	}

	c->claimed_key = key;
	return 0;
}

static struct mape_policy *mape_policy_find_key_rcu(const struct mape_net *mnet,
						    bool by_ifindex,
						    int ifindex,
						    const char *ifname)
{
	struct mape_policy *pol;

	list_for_each_entry_rcu(pol, &mnet->policies, list) {
		if (by_ifindex) {
			if (pol->by_ifindex && pol->ifindex == ifindex)
				return pol;
		} else if (!pol->by_ifindex && strcmp(pol->ifname, ifname) == 0) {
			return pol;
		}
	}
	return NULL;
}

static struct mape_policy *mape_policy_match_dev_rcu(const struct mape_net *mnet,
						     const struct net_device *dev)
{
	struct mape_policy *pol, *name_match = NULL;

	list_for_each_entry_rcu(pol, &mnet->policies, list) {
		if (pol->by_ifindex) {
			if (pol->ifindex == dev->ifindex)
				return pol;
		} else if (!name_match &&
			   strncmp(pol->ifname, dev->name, IFNAMSIZ) == 0) {
			name_match = pol;
		}
	}
	return name_match;
}

/*
 * Netlink skips the consistency check while cb->seq is 0, so the generation
 * skips 0 on wrap. Readers use READ_ONCE without the lock.
 */
static void mape_policy_gen_bump_locked(struct mape_net *mnet)
{
	unsigned int gen = mnet->policy_gen + 1;

	WRITE_ONCE(mnet->policy_gen, gen ? gen : 1);
}

static struct mape_policy *mape_policy_find_key_locked(const struct mape_net *mnet,
						       bool by_ifindex,
						       int ifindex,
						       const char *ifname)
{
	struct mape_policy *pol;

	list_for_each_entry(pol, &mnet->policies, list) {
		if (by_ifindex) {
			if (pol->by_ifindex && pol->ifindex == ifindex)
				return pol;
		} else if (!pol->by_ifindex && strcmp(pol->ifname, ifname) == 0) {
			return pol;
		}
	}
	return NULL;
}

static unsigned int mape_snat_hook(void *priv, struct sk_buff *skb,
				   const struct nf_hook_state *state)
{
	struct mape_net *mnet = priv;
	struct mape_policy *pol;
	struct nf_conn *ct;
	enum ip_conntrack_info ctinfo;
	struct nf_nat_range2 range = { 0 };
	struct mape_candidate_ctx ctx;
	enum mape_result rc;
	unsigned short port = 0;
	unsigned int start, ret, limit;
	u8 proto;

	if (!state->out || skb->protocol != htons(ETH_P_IP))
		return NF_ACCEPT;

	rcu_read_lock();
	pol = mape_policy_match_dev_rcu(mnet, state->out);
	if (!pol) {
		rcu_read_unlock();
		return NF_ACCEPT;
	}

	ct = nf_ct_get(skb, &ctinfo);
	if (!ct || nf_ct_l3num(ct) != NFPROTO_IPV4 ||
	    nf_ct_is_confirmed(ct) || nf_nat_initialized(ct, NF_NAT_MANIP_SRC)) {
		rcu_read_unlock();
		return NF_ACCEPT;
	}

	proto = nf_ct_protonum(ct);
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP &&
	    proto != IPPROTO_ICMP) {
		rcu_read_unlock();
		return NF_ACCEPT;
	}

	if (proto == IPPROTO_ICMP &&
	    ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.dst.u.icmp.type != ICMP_ECHO) {
		range.flags = NF_NAT_RANGE_MAP_IPS;
		range.min_addr.ip = pol->public_ip;
		range.max_addr.ip = pol->public_ip;
		ret = nf_nat_setup_info(ct, &range, NF_NAT_MANIP_SRC);
		rcu_read_unlock();
		if (ret != NF_ACCEPT) {
			atomic64_inc(&mnet->stats.nat_fail);
			return NF_DROP;
		}
		atomic64_inc(&mnet->stats.icmp_mapped);
		return NF_ACCEPT;
	}

	ctx.mnet = mnet;
	ctx.pol = pol;
	ctx.ct = ct;
	ctx.reply = ct->tuplehash[IP_CT_DIR_REPLY].tuple;
	ctx.zone_id = nf_ct_zone_id(nf_ct_zone(ct), IP_CT_DIR_REPLY);
	ctx.proto = proto;
	ctx.is_icmp_echo = (proto == IPPROTO_ICMP);

	start = (unsigned int)atomic_fetch_add_relaxed(1, &pol->ticket) % pol->count;
	limit = pol->auto_budget ? min_t(u32, pol->budget, MAPE_SNAT_FAST_PROBES)
				 : pol->budget;
	rc = mape_select_order(pol->data, pol->data + pol->count, pol->count,
			       start, limit, mape_try_claim_port, &ctx, &port);
	/* Bound extra conntrack lookups under sustained exhaustion. Explicit
	 * nonzero budgets always take precedence, including values above 64.
	 */
	if (rc == MAPE_BUDGET && limit < pol->budget &&
	    __ratelimit(&pol->extend_limit)) {
		atomic64_inc(&mnet->stats.extended);
		rc = mape_select_order_from(pol->data, pol->data + pol->count,
					    pol->count, start, limit, pol->budget,
					    mape_try_claim_port, &ctx, &port);
	}
	if (rc != MAPE_FOUND) {
		rcu_read_unlock();
		if (rc == MAPE_EXHAUSTED)
			atomic64_inc(&mnet->stats.exhausted);
		else
			atomic64_inc(&mnet->stats.budget_miss);
		return NF_DROP;
	}

	range.flags = NF_NAT_RANGE_MAP_IPS | NF_NAT_RANGE_PROTO_SPECIFIED;
	range.min_addr.ip = pol->public_ip;
	range.max_addr.ip = pol->public_ip;
	if (ctx.is_icmp_echo) {
		range.min_proto.icmp.id = htons(port);
		range.max_proto.icmp.id = htons(port);
	} else {
		range.min_proto.all = htons(port);
		range.max_proto.all = htons(port);
	}

	ret = nf_nat_setup_info(ct, &range, NF_NAT_MANIP_SRC);
	rcu_read_unlock();

	if (ret != NF_ACCEPT) {
		mape_claim_release(mnet, &ctx.claimed_key, ct);
		atomic64_inc(&mnet->stats.nat_fail);
		return NF_DROP;
	}

	atomic64_inc(&mnet->stats.selected);
	if (ctx.is_icmp_echo)
		atomic64_inc(&mnet->stats.icmp_mapped);
	return NF_ACCEPT;
}

static const struct nla_policy mape_snat_policy[MAPE_ATTR_MAX + 1] = {
	[MAPE_ATTR_UNSPEC]		= { .strict_start_type = MAPE_ATTR_PAD },
	[MAPE_ATTR_PAD]			= { .type = NLA_REJECT },
	[MAPE_ATTR_IFINDEX]		= { .type = NLA_U32 },
	[MAPE_ATTR_PUBLIC_IP]		= { .type = NLA_U32 },
	[MAPE_ATTR_PORTS]		= NLA_POLICY_MIN_LEN(sizeof(u16)),
	[MAPE_ATTR_PORT_BITMAP]		= NLA_POLICY_EXACT_LEN(MAPE_SNAT_BITMAP_BYTES),
	[MAPE_ATTR_BUDGET]		= { .type = NLA_U32 },
	[MAPE_ATTR_PORT_COUNT]		= { .type = NLA_U32 },
	[MAPE_ATTR_STRIDE]		= { .type = NLA_U32 },
	[MAPE_ATTR_STAT_SELECTED]	= { .type = NLA_U64 },
	[MAPE_ATTR_STAT_PENDING_HITS]	= { .type = NLA_U64 },
	[MAPE_ATTR_STAT_RECHECK_HITS]	= { .type = NLA_U64 },
	[MAPE_ATTR_STAT_EXHAUSTED]	= { .type = NLA_U64 },
	[MAPE_ATTR_STAT_BUDGET_MISS]	= { .type = NLA_U64 },
	[MAPE_ATTR_STAT_CLAIM_OVERFLOW]	= { .type = NLA_U64 },
	[MAPE_ATTR_STAT_CLAIMS_REAPED]	= { .type = NLA_U64 },
	[MAPE_ATTR_STAT_NAT_FAIL]	= { .type = NLA_U64 },
	[MAPE_ATTR_STAT_ICMP_MAPPED]	= { .type = NLA_U64 },
	[MAPE_ATTR_STAT_ACTIVE_CLAIMS]	= { .type = NLA_U64 },
	[MAPE_ATTR_IFNAME]		= { .type = NLA_NUL_STRING, .len = IFNAMSIZ - 1 },
	[MAPE_ATTR_STAT_EXTENDED]	= { .type = NLA_U64 },
	[MAPE_ATTR_STAT_HOOK_REGISTERED]	= { .type = NLA_U64 },
};

static int mape_ensure_hook_locked(struct net *net, struct mape_net *mnet)
{
	int err;

	if (!mnet->claims) {
		struct mape_claim_table *claims = mape_claim_table_alloc();

		if (!claims)
			return -ENOMEM;
		smp_store_release(&mnet->claims, claims);
	}

	if (mnet->hook_registered)
		return 0;

	err = nf_ct_netns_get(net, NFPROTO_IPV4);
	if (err)
		return err;

	err = nf_nat_ipv4_register_fn(net, &mnet->nat_hook);
	if (err) {
		nf_ct_netns_put(net, NFPROTO_IPV4);
		return err;
	}

	WRITE_ONCE(mnet->hook_registered, true);
	return 0;
}

static void mape_maybe_unhook_locked(struct net *net, struct mape_net *mnet)
{
	if (!mnet->hook_registered || mnet->policy_count > 0)
		return;

	nf_nat_ipv4_unregister_fn(net, &mnet->nat_hook);
	WRITE_ONCE(mnet->hook_registered, false);
	synchronize_rcu();
	/* Keep live claims across a rapid policy reinstall until reaped. */
	nf_ct_netns_put(net, NFPROTO_IPV4);
}

static void mape_unhook_work(struct work_struct *work)
{
	struct mape_net *mnet = container_of(work, struct mape_net, unhook_work);

	/* Outside RTNL; recheck in case a new policy won the race. */
	mutex_lock(&mnet->lock);
	mape_maybe_unhook_locked(mnet->net, mnet);
	mutex_unlock(&mnet->lock);
}

static int mape_parse_selector(struct genl_info *info, bool *by_ifindex,
			       int *ifindex, char ifname[IFNAMSIZ])
{
	bool has_ifindex = info->attrs[MAPE_ATTR_IFINDEX] != NULL;
	bool has_ifname = info->attrs[MAPE_ATTR_IFNAME] != NULL;
	ssize_t len;
	u32 ifindex_u32;

	if (has_ifindex == has_ifname)
		return -EINVAL;

	if (has_ifindex) {
		ifindex_u32 = nla_get_u32(info->attrs[MAPE_ATTR_IFINDEX]);
		if (!ifindex_u32 || ifindex_u32 > INT_MAX)
			return -EINVAL;
		*by_ifindex = true;
		*ifindex = (int)ifindex_u32;
		ifname[0] = '\0';
		return 0;
	}

	len = nla_strscpy(ifname, info->attrs[MAPE_ATTR_IFNAME], IFNAMSIZ);
	if (len < 1 || !dev_valid_name(ifname))
		return -EINVAL;

	*by_ifindex = false;
	*ifindex = 0;
	return 0;
}

static int mape_cmd_set_policy(struct sk_buff *skb, struct genl_info *info)
{
	struct net *net = genl_info_net(info);
	struct mape_net *mnet = net_generic(net, mape_net_id);
	struct mape_policy *pol, *old;
	const struct nlattr *list = info->attrs[MAPE_ATTR_PORTS];
	const struct nlattr *bitmap = info->attrs[MAPE_ATTR_PORT_BITMAP];
	const u8 *bits = NULL;
	char ifname[IFNAMSIZ];
	bool by_ifindex = false;
	int ifindex = 0;
	u32 count, budget, stride, i;
	__be32 public_ip;
	bool dev_exists;
	int err;

	err = mape_parse_selector(info, &by_ifindex, &ifindex, ifname);
	if (err)
		return err;

	if (!info->attrs[MAPE_ATTR_PUBLIC_IP] || !!list == !!bitmap)
		return -EINVAL;

	public_ip = nla_get_be32(info->attrs[MAPE_ATTR_PUBLIC_IP]);
	if (!public_ip)
		return -EINVAL;

	if (bitmap) {
		bits = nla_data(bitmap);
		if (mape_port_test(bits, 0))
			return -EINVAL;
		count = 0;
		for (i = 0; i < MAPE_SNAT_BITMAP_BYTES; i++)
			count += hweight8(bits[i]);
	} else {
		if (nla_len(list) % sizeof(u16))
			return -EINVAL;
		count = nla_len(list) / sizeof(u16);
	}
	if (!count)
		return -EINVAL;

	budget = info->attrs[MAPE_ATTR_BUDGET] ?
		 nla_get_u32(info->attrs[MAPE_ATTR_BUDGET]) : 0;

	stride = mape_stride(count);
	if (!stride)
		return -EINVAL;

	pol = kvzalloc(struct_size(pol, data, (size_t)count * 2), GFP_KERNEL);
	if (!pol)
		return -ENOMEM;

	pol->by_ifindex = by_ifindex;
	pol->ifindex = ifindex;
	strscpy(pol->ifname, ifname, IFNAMSIZ);
	pol->public_ip = public_ip;
	pol->count = count;
	pol->auto_budget = !budget;
	pol->budget = min_t(u32, count, budget ?: MAPE_SNAT_DEFAULT_BUDGET);
	ratelimit_state_init(&pol->extend_limit, HZ / 8, MAPE_EXTEND_BURST);
	/* Count throttling via budget_miss instead of logging in the packet path. */
	ratelimit_set_flags(&pol->extend_limit, RATELIMIT_MSG_ON_RELEASE);
	pol->stride = stride;
	atomic_set(&pol->ticket, 0);
	if (bits) {
		u32 n = 0;

		for (i = 1; i <= 65535; i++)
			if (mape_port_test(bits, i))
				pol->data[n++] = i;
	} else {
		unsigned long *seen = bitmap_zalloc(65536, GFP_KERNEL);

		if (!seen) {
			kvfree(pol);
			return -ENOMEM;
		}
		memcpy(pol->data, nla_data(list), nla_len(list));
		for (i = 0; i < count; i++) {
			u16 port = pol->data[i];

			if (!port || test_and_set_bit(port, seen)) {
				bitmap_free(seen);
				kvfree(pol);
				return -EINVAL;
			}
		}
		bitmap_free(seen);
	}
	if (mape_build_hybrid_order(pol->data + count, count,
				    MAPE_SNAT_HYBRID_NEAR) != count) {
		kvfree(pol);
		return -EINVAL;
	}

	mutex_lock(&mnet->lock);
	/* Unlisting precedes NETDEV_UNREGISTER. The notifier takes this same
	 * mutex, so it cannot miss a policy published after the lookup.
	 */
	if (by_ifindex) {
		rcu_read_lock();
		dev_exists = dev_get_by_index_rcu(net, ifindex) != NULL;
		rcu_read_unlock();
		if (!dev_exists) {
			mutex_unlock(&mnet->lock);
			kvfree(pol);
			return -ENODEV;
		}
	}
	err = mape_ensure_hook_locked(net, mnet);
	if (err) {
		mutex_unlock(&mnet->lock);
		kvfree(pol);
		return err;
	}

	old = mape_policy_find_key_locked(mnet, pol->by_ifindex, pol->ifindex,
					  pol->ifname);
	if (old) {
		atomic_set(&pol->ticket, atomic_read(&old->ticket));
		list_replace_rcu(&old->list, &pol->list);
		kvfree_rcu(old, rcu);
	} else {
		list_add_rcu(&pol->list, &mnet->policies);
		mnet->policy_count++;
	}
	mape_policy_gen_bump_locked(mnet);
	mutex_unlock(&mnet->lock);
	return 0;
}

static int mape_cmd_del_policy(struct sk_buff *skb, struct genl_info *info)
{
	struct net *net = genl_info_net(info);
	struct mape_net *mnet = net_generic(net, mape_net_id);
	struct mape_policy *old;
	char ifname[IFNAMSIZ];
	bool by_ifindex = false;
	int ifindex = 0;
	int err;

	err = mape_parse_selector(info, &by_ifindex, &ifindex, ifname);
	if (err)
		return err;

	mutex_lock(&mnet->lock);
	old = mape_policy_find_key_locked(mnet, by_ifindex, ifindex, ifname);
	if (!old) {
		mutex_unlock(&mnet->lock);
		return -ENOENT;
	}

	list_del_rcu(&old->list);
	mnet->policy_count--;
	mape_policy_gen_bump_locked(mnet);
	kvfree_rcu(old, rcu);
	mape_maybe_unhook_locked(net, mnet);
	mutex_unlock(&mnet->lock);
	return 0;
}

static int mape_fill_policy(struct sk_buff *skb, u32 portid, u32 seq, int flags,
			    const struct mape_policy *pol, u8 cmd,
			    struct netlink_callback *cb)
{
	void *hdr;

	hdr = genlmsg_put(skb, portid, seq, &mape_snat_family, flags, cmd);
	if (!hdr)
		return -EMSGSIZE;
	if (cb)
		genl_dump_check_consistent(cb, hdr);

	if ((pol->by_ifindex ? nla_put_u32(skb, MAPE_ATTR_IFINDEX, pol->ifindex)
			     : nla_put_string(skb, MAPE_ATTR_IFNAME, pol->ifname)) ||
	    nla_put_be32(skb, MAPE_ATTR_PUBLIC_IP, pol->public_ip) ||
	    nla_put_u32(skb, MAPE_ATTR_PORT_COUNT, pol->count) ||
	    nla_put_u32(skb, MAPE_ATTR_BUDGET, pol->budget) ||
	    nla_put_u32(skb, MAPE_ATTR_STRIDE, pol->stride))
		goto too_small;

	if (cmd == MAPE_CMD_GET_POLICY_DETAIL) {
		struct nlattr *attr;
		u8 *bits;
		u32 i;

		attr = nla_reserve(skb, MAPE_ATTR_PORT_BITMAP, MAPE_SNAT_BITMAP_BYTES);
		if (!attr)
			goto too_small;
		bits = nla_data(attr);
		memset(bits, 0, MAPE_SNAT_BITMAP_BYTES);
		for (i = 0; i < pol->count; i++)
			mape_port_set(bits, pol->data[i]);
	}
	genlmsg_end(skb, hdr);
	return 0;

too_small:
	genlmsg_cancel(skb, hdr);
	return -EMSGSIZE;
}

static int mape_cmd_get_policy(struct sk_buff *skb, struct genl_info *info)
{
	struct net *net = genl_info_net(info);
	struct mape_net *mnet = net_generic(net, mape_net_id);
	struct mape_policy *pol;
	struct sk_buff *msg;
	char ifname[IFNAMSIZ];
	bool by_ifindex = false;
	int ifindex = 0;
	u8 cmd = info->genlhdr->cmd;
	size_t size = NLMSG_DEFAULT_SIZE;
	int err;

	err = mape_parse_selector(info, &by_ifindex, &ifindex, ifname);
	if (err)
		return err;

	if (cmd == MAPE_CMD_GET_POLICY_DETAIL)
		size += nla_total_size(MAPE_SNAT_BITMAP_BYTES);
	msg = genlmsg_new(size, GFP_KERNEL);
	if (!msg)
		return -ENOMEM;

	/* Metadata and ports must come from the same RCU snapshot. */
	rcu_read_lock();
	pol = mape_policy_find_key_rcu(mnet, by_ifindex, ifindex, ifname);
	err = pol ? mape_fill_policy(msg, info->snd_portid, info->snd_seq, 0,
				     pol, cmd, NULL) : -ENOENT;
	rcu_read_unlock();
	if (err) {
		nlmsg_free(msg);
		return err;
	}

	return genlmsg_reply(msg, info);
}

static int mape_cmd_dump_policy(struct sk_buff *skb, struct netlink_callback *cb)
{
	struct net *net = sock_net(skb->sk);
	struct mape_net *mnet = net_generic(net, mape_net_id);
	struct mape_policy *pol;
	long skip = cb->args[0];
	long idx = 0;

	/*
	 * The walk resumes by position, so a list change between batches can
	 * skip or repeat a policy. Netlink then marks the next message and
	 * NLMSG_DONE with NLM_F_DUMP_INTR; clients must retry the dump.
	 */
	cb->seq = READ_ONCE(mnet->policy_gen);

	rcu_read_lock();
	list_for_each_entry_rcu(pol, &mnet->policies, list) {
		if (idx < skip) {
			idx++;
			continue;
		}
		if (mape_fill_policy(skb, NETLINK_CB(cb->skb).portid,
				     cb->nlh->nlmsg_seq, NLM_F_MULTI,
				     pol, MAPE_CMD_GET_POLICY, cb))
			break;
		idx++;
	}
	rcu_read_unlock();

	cb->args[0] = idx;
	return skb->len;
}

static int mape_cmd_get_stats(struct sk_buff *skb, struct genl_info *info)
{
	struct net *net = genl_info_net(info);
	struct mape_net *mnet = net_generic(net, mape_net_id);
	struct mape_claim_table *claims = smp_load_acquire(&mnet->claims);
	struct sk_buff *msg;
	void *hdr;
	u64 active;

	msg = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!msg)
		return -ENOMEM;

	hdr = genlmsg_put(msg, info->snd_portid, info->snd_seq,
			  &mape_snat_family, 0, MAPE_CMD_GET_STATS);
	if (!hdr) {
		nlmsg_free(msg);
		return -EMSGSIZE;
	}

	active = claims ? (u64)atomic_read(&claims->active) : 0;

	if (nla_put_u64_64bit(msg, MAPE_ATTR_STAT_SELECTED,
			      (u64)atomic64_read(&mnet->stats.selected),
			      MAPE_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, MAPE_ATTR_STAT_PENDING_HITS,
			      (u64)atomic64_read(&mnet->stats.pending_hits),
			      MAPE_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, MAPE_ATTR_STAT_RECHECK_HITS,
			      (u64)atomic64_read(&mnet->stats.recheck_hits),
			      MAPE_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, MAPE_ATTR_STAT_EXHAUSTED,
			      (u64)atomic64_read(&mnet->stats.exhausted),
			      MAPE_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, MAPE_ATTR_STAT_BUDGET_MISS,
			      (u64)atomic64_read(&mnet->stats.budget_miss),
			      MAPE_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, MAPE_ATTR_STAT_CLAIM_OVERFLOW,
			      (u64)atomic64_read(&mnet->stats.claim_overflow),
			      MAPE_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, MAPE_ATTR_STAT_CLAIMS_REAPED,
			      (u64)atomic64_read(&mnet->stats.claims_reaped),
			      MAPE_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, MAPE_ATTR_STAT_NAT_FAIL,
			      (u64)atomic64_read(&mnet->stats.nat_fail),
			      MAPE_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, MAPE_ATTR_STAT_ICMP_MAPPED,
			      (u64)atomic64_read(&mnet->stats.icmp_mapped),
			      MAPE_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, MAPE_ATTR_STAT_ACTIVE_CLAIMS,
			      active, MAPE_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, MAPE_ATTR_STAT_EXTENDED,
			      (u64)atomic64_read(&mnet->stats.extended),
			      MAPE_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, MAPE_ATTR_STAT_HOOK_REGISTERED,
			      READ_ONCE(mnet->hook_registered), MAPE_ATTR_PAD)) {
		genlmsg_cancel(msg, hdr);
		nlmsg_free(msg);
		return -EMSGSIZE;
	}

	genlmsg_end(msg, hdr);
	return genlmsg_reply(msg, info);
}

static const struct genl_small_ops mape_snat_ops[] = {
	{
		.cmd	= MAPE_CMD_SET_POLICY,
		.doit	= mape_cmd_set_policy,
		.flags	= GENL_ADMIN_PERM,
	},
	{
		.cmd	= MAPE_CMD_DEL_POLICY,
		.doit	= mape_cmd_del_policy,
		.flags	= GENL_ADMIN_PERM,
	},
	{
		.cmd	= MAPE_CMD_GET_POLICY,
		.doit	= mape_cmd_get_policy,
		.dumpit	= mape_cmd_dump_policy,
	},
	{
		.cmd	= MAPE_CMD_GET_POLICY_DETAIL,
		.doit	= mape_cmd_get_policy,
		.flags	= GENL_ADMIN_PERM,
	},
	{
		.cmd	= MAPE_CMD_GET_STATS,
		.doit	= mape_cmd_get_stats,
	},
};

static struct genl_family mape_snat_family __ro_after_init = {
	.name		= MAPE_SNAT_GENL_NAME,
	.version	= MAPE_SNAT_GENL_VERSION,
	.maxattr	= MAPE_ATTR_MAX,
	.policy		= mape_snat_policy,
	.netnsok	= true,
	.module		= THIS_MODULE,
	.small_ops	= mape_snat_ops,
	.n_small_ops	= ARRAY_SIZE(mape_snat_ops),
	.resv_start_op	= MAPE_CMD_MAX + 1,
};

static int mape_netdev_event(struct notifier_block *nb, unsigned long event,
			     void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct net *net = dev_net(dev);
	struct mape_net *mnet = net_generic(net, mape_net_id);
	struct mape_policy *old;

	if (event != NETDEV_UNREGISTER)
		return NOTIFY_DONE;

	mutex_lock(&mnet->lock);
	old = mape_policy_find_key_locked(mnet, true, dev->ifindex, NULL);
	if (old) {
		list_del_rcu(&old->list);
		mnet->policy_count--;
		mape_policy_gen_bump_locked(mnet);
		kvfree_rcu(old, rcu);
		if (!mnet->policy_count)
			schedule_work(&mnet->unhook_work);
	}
	mutex_unlock(&mnet->lock);

	return NOTIFY_DONE;
}

static struct notifier_block mape_netdev_notifier = {
	.notifier_call = mape_netdev_event,
};

static int __net_init mape_net_init(struct net *net)
{
	struct mape_net *mnet = net_generic(net, mape_net_id);

	mutex_init(&mnet->lock);
	INIT_LIST_HEAD(&mnet->policies);
	mnet->policy_gen = 1;
	mnet->net = net;
	INIT_WORK(&mnet->unhook_work, mape_unhook_work);
	INIT_DELAYED_WORK(&mnet->reaper, mape_claim_reaper);
	mnet->nat_hook.hook = mape_snat_hook;
	mnet->nat_hook.pf = NFPROTO_IPV4;
	mnet->nat_hook.hooknum = NF_INET_POST_ROUTING;
	mnet->nat_hook.priority = NF_IP_PRI_NAT_SRC - 10;
	mnet->nat_hook.priv = mnet;
	return 0;
}

static void __net_exit mape_net_exit(struct net *net)
{
	struct mape_net *mnet = net_generic(net, mape_net_id);
	struct mape_policy *pol, *tmp;
	bool had_hook;

	cancel_work_sync(&mnet->unhook_work);
	mutex_lock(&mnet->lock);
	had_hook = mnet->hook_registered;
	if (had_hook) {
		nf_nat_ipv4_unregister_fn(net, &mnet->nat_hook);
		WRITE_ONCE(mnet->hook_registered, false);
	}
	list_for_each_entry_safe(pol, tmp, &mnet->policies, list) {
		list_del_rcu(&pol->list);
		kvfree_rcu(pol, rcu);
	}
	mnet->policy_count = 0;
	mutex_unlock(&mnet->lock);

	synchronize_rcu();
	WRITE_ONCE(mnet->reap_stop, true);
	cancel_delayed_work_sync(&mnet->reaper);
	mape_claim_table_drain(mnet);
	kvfree(mnet->claims);
	mnet->claims = NULL;
	if (had_hook)
		nf_ct_netns_put(net, NFPROTO_IPV4);
}

static struct pernet_operations mape_net_ops = {
	.init	= mape_net_init,
	.exit	= mape_net_exit,
	.id	= &mape_net_id,
	.size	= sizeof(struct mape_net),
};

static int __init mape_snat_init(void)
{
	int err;

	err = register_pernet_subsys(&mape_net_ops);
	if (err)
		return err;

	err = register_netdevice_notifier(&mape_netdev_notifier);
	if (err)
		goto err_pernet;

	err = genl_register_family(&mape_snat_family);
	if (err)
		goto err_netdev;

	return 0;

err_netdev:
	unregister_netdevice_notifier(&mape_netdev_notifier);
err_pernet:
	unregister_pernet_subsys(&mape_net_ops);
	rcu_barrier();
	return err;
}

static void __exit mape_snat_exit(void)
{
	genl_unregister_family(&mape_snat_family);
	unregister_netdevice_notifier(&mape_netdev_notifier);
	unregister_pernet_subsys(&mape_net_ops);
	rcu_barrier();
}

module_init(mape_snat_init);
module_exit(mape_snat_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Cross-block MAP-E source NAT prototype with pending-claim tracking");
