// SPDX-License-Identifier: GPL-2.0-only
/* Runs the EIM and EIF lifetime code of kernel/psnat.c itself, which the
 * Makefile copies to eim_flows.h. tests/eim_lifecycle.c is a model of the EIM
 * part that also covers threads.
 */
#include "kernel_shim.h"
#include "psnat_uapi.h"
#include "selector.h"

enum {
	IPS_SEEN_REPLY_BIT = 1,
	IPS_CONFIRMED_BIT = 3,
	IPS_DYING_BIT = 9,
	IPS_OFFLOAD_BIT = 14,
};

struct nf_conntrack { atomic_t use; };
struct nf_conn {
	struct nf_conntrack ct_general;
	unsigned long status;
	unsigned long timeout;
};

#define test_bit(bit, word) (*(word) >> (bit) & 1UL)
#define refcount_read(ref) atomic_read(ref)
#define nf_ct_is_dying(ct) test_bit(IPS_DYING_BIT, &(ct)->status)
#define nf_ct_is_confirmed(ct) test_bit(IPS_CONFIRMED_BIT, &(ct)->status)
#define nf_ct_is_expired(ct) time_after_eq(jiffies, (ct)->timeout)
#define nf_conntrack_get(ref) atomic_inc(&(ref)->use)

static unsigned int live_cts;

static void nf_ct_put(struct nf_conn *ct)
{
	assert(!locks_held && atomic_read(&ct->ct_general.use) > 0);
	if (--ct->ct_general.use.v)
		return;
	live_cts--;
	free(ct);
}

struct psnat_policy;
struct psnat_eim_table;
struct psnat_net {
	struct psnat_eim_table *eim;
	bool reap_stop;
	struct delayed_work reaper;
	struct { atomic64_t eim_evictions; } stats;
};

#include "eim_flows.h"

static struct psnat_net net;

static struct nf_conn *flow_new(bool confirmed, unsigned int seconds)
{
	struct nf_conn *ct = calloc(1, sizeof(*ct));

	assert(ct);
	atomic_set(&ct->ct_general.use, 1);
	ct->status = confirmed ? 1UL << IPS_CONFIRMED_BIT : 0;
	ct->timeout = jiffies + seconds * HZ;
	live_cts++;
	return ct;
}

static void flow_end(struct nf_conn *ct)
{
	ct->status |= 1UL << IPS_DYING_BIT;
	nf_ct_put(ct);
}

static struct psnat_eim_key eim_key(u32 ip, u16 port)
{
	struct psnat_eim_key key;

	memset(&key, 0, sizeof(key));
	key.src_ip = ip;
	key.public_ip = 9;
	key.src_port = htons(port);
	key.proto = IPPROTO_UDP;
	return key;
}

static u16 publish(const struct psnat_eim_key *key, u16 port, struct nf_conn *ct)
{
	bool anchored;

	return psnat_eim_publish(&net, key, port, ct, false, NULL, &anchored);
}

static bool bound(const struct psnat_eim_key *key)
{
	u16 port;

	return psnat_eim_lookup(&net, key, &port);
}

static void sweep(void)
{
	psnat_eif_sweep(net.eim, false, 0);
	for (unsigned int b = 0; b < PSNAT_EIM_BUCKETS; b++)
		psnat_eim_sweep_bucket(net.eim, &net.eim->buckets[b], false);
}

static void run(unsigned int seconds)
{
	for (unsigned int i = 0; i < 2 * seconds; i++) {
		jiffies += HZ / 2;
		sweep();
	}
}

static struct psnat_eif_map *map_new(const struct psnat_eim_key *key, u16 port)
{
	struct psnat_eif_map *map = kzalloc(sizeof(*map), GFP_ATOMIC);

	assert(map);
	psnat_flows_init(&map->flows);
	psnat_flows_init(&map->waiting);
	map->src_ip = key->src_ip;
	map->src_port = key->src_port;
	map->public_ip = key->public_ip;
	map->public_port = htons(port);
	hlist_add_head(&map->node, &net.eim->reverse[0].maps);
	atomic_inc(&net.eim->eif_maps);
	return map;
}

static void map_send(struct psnat_eif_map *map, struct nf_conn *ct)
{
	LIST_HEAD(retired);

	psnat_flows_prune(&map->flows, PSNAT_FLOW_PRUNE, &retired);
	assert(psnat_flow_add(&map->flows, ct));
	psnat_flows_put(&retired);
}

static void map_receive(struct psnat_eif_map *map, struct nf_conn *ct)
{
	LIST_HEAD(retired);

	psnat_eif_track_inbound_locked(map, ct, &retired);
	psnat_flows_put(&retired);
}

static void check_empty(void)
{
	psnat_eif_sweep(net.eim, true, 0);
	psnat_eim_table_drain(&net);
	assert(!atomic_read(&net.eim->active) && !atomic_read(&net.eim->eif_maps));
	for (unsigned int port = 0; port < 65536; port++)
		assert(!atomic_read(&net.eim->port_use[port]));
	assert(!live_allocs && !live_cts && !locks_held);
}

static void test_any_flow_keeps_the_binding(void)
{
	enum { FLOWS = 1000 };
	struct psnat_eim_key key = eim_key(1, 1);
	struct nf_conn *cts[FLOWS];

	for (int lasting = 0; lasting < FLOWS; lasting += FLOWS / 2 - 1) {
		for (int i = 0; i < FLOWS; i++) {
			cts[i] = flow_new(true, 100000);
			assert(publish(&key, 5000, cts[i]) == 5000);
		}
		for (int i = 0; i < FLOWS; i++) {
			if (i != lasting)
				flow_end(cts[i]);
		}
		sweep();
		assert(live_cts == 1);
		run(600);
		assert(bound(&key));
		flow_end(cts[lasting]);
		run(119);
		assert(atomic_read(&net.eim->active) == 1);
		run(2);
		assert(atomic_read(&net.eim->active) == 0);
	}
	check_empty();
	puts("PASS: any one of 1,000 flows keeps a binding, and none is held after its end");
}

static void test_flow_states(void)
{
	struct psnat_eim_key key = eim_key(1, 1);
	struct nf_conn *ct = flow_new(true, 0);

	/* The old timeout may still be visible right after the confirmation. */
	publish(&key, 5000, ct);
	sweep();
	assert(atomic_read(&ct->ct_general.use) == 2);
	ct->timeout = jiffies + 30 * HZ;
	run(29);
	assert(atomic_read(&ct->ct_general.use) == 2);
	/* Conntrack has not collected it yet. */
	run(2);
	assert(atomic_read(&ct->ct_general.use) == 1);
	nf_ct_put(ct);

	ct = flow_new(true, 0);
	ct->status |= 1UL << IPS_OFFLOAD_BIT;
	publish(&key, 5000, ct);
	run(300);
	assert(bound(&key) && atomic_read(&ct->ct_general.use) == 2);
	flow_end(ct);

	/* Dropped after the NAT hook. The claim table holds the other reference. */
	ct = flow_new(false, 0);
	publish(&key, 5000, ct);
	run(1);
	assert(atomic_read(&ct->ct_general.use) == 2);
	run(2);
	assert(atomic_read(&ct->ct_general.use) == 1);
	nf_ct_put(ct);
	check_empty();
	puts("PASS: just confirmed, expired, offloaded and dropped flows");
}

static void test_flood(void)
{
	enum { PER_TICK = 40, LIVE = 60 * HZ * PER_TICK };
	struct nf_conn **cts = calloc(LIVE, sizeof(*cts));
	struct psnat_eim_key key = eim_key(1, 1);
	struct psnat_eif_map *map = map_new(&key, 5000);

	assert(cts);
	/* The reaper does not run at all. */
	for (int i = 0; i < 3 * LIVE; i++) {
		struct nf_conn **ct = &cts[i % LIVE];

		if (i % PER_TICK == 0)
			jiffies++;
		if (*ct)
			flow_end(*ct);
		*ct = flow_new(true, 60);
		publish(&key, 5000, *ct);
		map_send(map, *ct);
		assert(live_cts < LIVE + LIVE / 2);
	}
	for (int i = 0; i < LIVE; i++)
		flow_end(cts[i]);
	sweep();
	assert(!live_cts);
	free(cts);
	check_empty();
	puts("PASS: a flood of new flows does not pile up ended ones");
}

static void test_full_table(void)
{
	struct psnat_eim_key key, inbound = eim_key(1, 2);
	struct nf_conn *ct = flow_new(true, 100000), *silent = flow_new(true, 100000);
	struct nf_conn *in = flow_new(true, 100000);
	struct psnat_eif_map *map = map_new(&inbound, 5001);
	unsigned int bindings = 0;

	in->status |= 1UL << IPS_SEEN_REPLY_BIT;
	ct->status |= 1UL << IPS_SEEN_REPLY_BIT;
	/* This endpoint has an answered inbound flow only. */
	publish(&inbound, 5001, in);
	psnat_eim_detach_anchor(&net, &inbound, in);
	map_receive(map, in);
	run(200);
	assert(bound(&inbound));

	for (u32 i = 0; atomic_read(&net.eim->active) < PSNAT_EIM_BINDINGS; i++) {
		key = eim_key(100 + (i >> 16), (u16)i);
		publish(&key, 6000, silent);
	}
	run(3);
	/* Enough to need room in nearly every bucket, though not to fill one. */
	for (u16 i = 0; i < 20000; i++) {
		key = eim_key(50, i);
		publish(&key, 7000, ct);
		bindings += bound(&key);
	}
	assert(bindings > 19900 && bound(&inbound));
	flow_end(silent);
	flow_end(ct);
	flow_end(in);
	check_empty();
	puts("PASS: a full table has room for new endpoints and keeps used ones");
}

static void test_mapping_is_open_only_after_it_sent(void)
{
	static struct nf_conn *dropped[10000];
	struct psnat_eim_key key = eim_key(1, 1);

	for (int rate = 30; rate <= 1000; rate *= 5) {
		for (int lasting = 0; lasting < 2; lasting++) {
			struct psnat_eif_map *map = map_new(&key, 5000);
			struct nf_conn *ct = flow_new(true, 100000);

			if (lasting) {
				map_send(map, ct);
				sweep();
			}
			/* Everything else is dropped after the NAT hook. */
			for (int i = 0; i < 10 * rate; i++) {
				dropped[i] = flow_new(false, 0);
				map_send(map, dropped[i]);
				if (i % (rate / 10) == 0)
					jiffies += HZ / 10;
				if (i % (rate / 2) == 0)
					sweep();
				assert(psnat_eif_map_live(map, true) == lasting);
			}
			for (int i = 0; i < 10 * rate; i++)
				nf_ct_put(dropped[i]);
			flow_end(ct);
			check_empty();
		}
	}
	puts("PASS: dropped flows neither open a mapping nor close a used one");
}

static void test_inbound_flows(void)
{
	struct psnat_eim_key key = eim_key(1, 1);
	struct psnat_eif_map *map = map_new(&key, 5000);
	struct nf_conn *out = flow_new(true, 100000), *in[200], *late;

	publish(&key, 5000, out);
	map_send(map, out);
	for (int i = 0; i < 200; i++) {
		in[i] = flow_new(true, 100000);
		map_receive(map, in[i]);
	}
	assert(map->waiting.count == PSNAT_EIF_WAITING);
	for (int i = 0; i < 200; i++)
		flow_end(in[i]);
	run(1);
	assert(map->waiting.count == 0 && live_cts == 1);

	/* The host answers only after its last outbound flow has ended. */
	late = flow_new(true, 100000);
	map_receive(map, late);
	flow_end(out);
	run(10);
	assert(!psnat_eif_map_live(map, true));
	late->status |= 1UL << IPS_SEEN_REPLY_BIT;
	assert(psnat_eif_map_live(map, true));
	run(300);
	assert(psnat_eif_map_live(map, true) && bound(&key));
	flow_end(late);
	run(1);
	assert(!atomic_read(&net.eim->eif_maps) && bound(&key));
	run(120);
	assert(!bound(&key));
	check_empty();
	puts("PASS: answered inbound flows keep mapping and binding, others do not");
}

static void test_no_memory_and_removal(void)
{
	struct psnat_eim_key key = eim_key(1, 1);
	struct nf_conn *ct = flow_new(true, 100000);

	fail_alloc = true;
	assert(publish(&key, 5000, ct) == 5000 && !bound(&key));
	fail_alloc = false;
	publish(&key, 5000, ct);
	psnat_eim_detach_anchor(&net, &key, ct);
	assert(atomic_read(&ct->ct_general.use) == 1 && bound(&key));
	psnat_eim_forget(&net, &key, 5001);
	assert(bound(&key));
	psnat_eim_forget(&net, &key, 5000);
	assert(!bound(&key));
	publish(&key, 5000, ct);
	psnat_eim_flush_ip(&net, 8);
	assert(bound(&key));
	psnat_eim_flush_ip(&net, 9);
	assert(!bound(&key));
	flow_end(ct);
	check_empty();
	puts("PASS: failed allocations, detached flows and lost addresses leak nothing");
}

int main(void)
{
	net.eim = psnat_eim_table_alloc();
	assert(net.eim);
	test_any_flow_keeps_the_binding();
	test_flow_states();
	test_flood();
	test_full_table();
	test_mapping_is_open_only_after_it_sent();
	test_inbound_flows();
	test_no_memory_and_removal();
	free(net.eim);
	return 0;
}
