// SPDX-License-Identifier: GPL-2.0-only
/* Runs the ECMP learning code of kernel/psnat.c itself, which the Makefile
 * copies to ecmp_learning.h, with userspace stand-ins for the kernel API.
 */
#include "kernel_shim.h"

static bool psnat_port_test(const u8 *bits, u16 port)
{
	return bits[port / 8] & 1u << port % 8;
}

struct psnat_ecmp_table;
struct psnat_net {
	struct psnat_ecmp_table *ecmp;
	struct { atomic64_t ecmp_samples, ecmp_timeouts; } stats;
	bool reap_stop;
	struct delayed_work reaper;
};

#include "ecmp_learning.h"

static struct psnat_net net;
static u8 all_ports[8192];

static struct psnat_ecmp_dst_key dst_key(u32 ip)
{
	struct psnat_ecmp_dst_key key;

	memset(&key, 0, sizeof(key));
	key.remote_ip = ip;
	return key;
}

static struct psnat_ecmp_dst *dst_find(u32 ip)
{
	struct psnat_ecmp_dst_key key = dst_key(ip);
	struct psnat_ecmp_dst_bucket *bucket =
		&net.ecmp->dsts[psnat_ecmp_dst_hash(net.ecmp, &key)];

	struct psnat_ecmp_dst *dst;

	hlist_for_each_entry(dst, &bucket->dsts, node) {
		if (!memcmp(&dst->key, &key, sizeof(key)))
			break;
	}
	return dst;
}

static unsigned int learned(const struct psnat_ecmp_dst *dst)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < dst->n_ports; i++)
		n += dst->ports[i].port != 0;
	return n;
}

static void drain(void)
{
	psnat_ecmp_table_drain(&net);
	assert(atomic_read(&net.ecmp->dsts_active) == 0);
	assert(atomic_read(&net.ecmp->inflight_active) == 0);
	assert(atomic_read(&net.ecmp->udp_inflight_active) == 0);
	assert(atomic_read(&net.ecmp->extra_ports) == 0);
	assert(live_allocs == 0 && !locks_held);
}

static void test_port_list_grows_on_demand(void)
{
	struct psnat_ecmp_dst_key key = dst_key(1);
	const struct psnat_ecmp_dst *dst;
	bool fast = false;

	psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	dst = dst_find(1);
	assert(dst && dst->n_ports == PSNAT_ECMP_FIRST_PORTS && learned(dst) == 1);
	for (unsigned int i = 1; i < PSNAT_ECMP_TOP_PORTS + 100; i++) {
		psnat_ecmp_record(&net, &key, (u16)(1000 + i), 100000, false, true);
		assert(learned(dst) == (i < PSNAT_ECMP_TOP_PORTS ? i + 1 : PSNAT_ECMP_TOP_PORTS));
		assert(dst->n_ports <= PSNAT_ECMP_TOP_PORTS && dst->n_ports < 2 * (i + PSNAT_ECMP_FIRST_PORTS));
	}
	/* In a full list, a faster port replaces a slower one. */
	psnat_ecmp_record(&net, &key, 9000, 60000, false, true);
	for (unsigned int i = 0; i < dst->n_ports; i++)
		fast |= dst->ports[i].port == 9000;
	assert(fast && learned(dst) == PSNAT_ECMP_TOP_PORTS);
	drain();
	puts("PASS: the ECMP port list of a destination grows on demand up to its limit");
}

/* Ports come in the order of their round-trip time, after a few near-best ones. */
static void test_candidate_order(void)
{
	struct psnat_ecmp_dst_key key = dst_key(1);
	unsigned int first[PSNAT_ECMP_TIER_MAX] = { 0 }, picks = 0;

	/* Port 1000 + i takes 100 ms + i * 100 us. Learn them in a mixed order. */
	for (unsigned int i = 0; i < 400; i++)
		psnat_ecmp_record(&net, &key, (u16)(1000 + i * 171 % 400),
				  100000 + i * 171 % 400 * 100, false, false);
	dst_find(1)->baseline_rtt_us = 130000;
	for (int round = 0; round < 1000; round++) {
		struct psnat_ecmp_cands cands;
		bool tracked, explore;
		unsigned int n = psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands,
							    &tracked, &explore);

		if (explore)
			continue;
		/* The faster half of 100 to 130 ms. */
		assert(n == 151);
		picks++;
		for (unsigned int i = 0; i < n; i++) {
			u16 port = psnat_ecmp_cand_next(&cands);

			if (i >= PSNAT_ECMP_TIER_MAX) {
				assert(port == 1000 + i);
				continue;
			}
			assert(port >= 1000 && port < 1000 + PSNAT_ECMP_TIER_MAX);
			if (i == 0)
				first[port - 1000]++;
		}
		kfree(cands.heap);
	}
	assert(picks > 700 && picks < 900);
	for (unsigned int i = 0; i < PSNAT_ECMP_TIER_MAX; i++)
		assert(first[i] > picks / 8);
	drain();
	puts("PASS: ECMP tries the fastest ports first and rotates among the best");
}

/* A port that no flow has confirmed for half an hour is forgotten, also when the
 * 32-bit time stamps wrap around.
 */
static void test_ports_expire(void)
{
	struct psnat_ecmp_dst_key key = dst_key(1);
	const unsigned long start = jiffies;
	struct psnat_ecmp_cands cands;
	bool tracked, explore;

	for (int wrap = 0; wrap < 2; wrap++) {
		if (wrap)
			jiffies = (1UL << 32) - PSNAT_ECMP_PORT_TTL / 2;
		for (u16 port = 1000; port < 1016; port++)
			psnat_ecmp_record(&net, &key, port, 100000, false, true);
		jiffies += PSNAT_ECMP_PORT_TTL - 1;
		for (u16 port = 1000; port < 1008; port++)
			psnat_ecmp_record(&net, &key, port, 100000, false, true);
		assert(learned(dst_find(1)) == 16);
		jiffies++;
		psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands, &tracked, &explore);
		kfree(cands.heap);
		assert(tracked && learned(dst_find(1)) == 8);
		for (unsigned int i = 0; i < dst_find(1)->n_ports; i++)
			assert(dst_find(1)->ports[i].port < 1008);
		drain();
	}
	jiffies = start;
	puts("PASS: ECMP forgets ports that were not used for 30 minutes");
}

/* However many ports are learned, the memory stays bounded. */
static void test_port_limit(void)
{
	struct psnat_ecmp_dst_key key;
	unsigned int extra;

	for (u32 ip = 1; ip <= 2000; ip++) {
		key = dst_key(ip);
		for (unsigned int i = 0; i < PSNAT_ECMP_TOP_PORTS; i++)
			psnat_ecmp_record(&net, &key, (u16)(1000 + i), 100000, false, true);
	}
	extra = (unsigned int)atomic_read(&net.ecmp->extra_ports);
	assert(extra <= PSNAT_ECMP_EXTRA_PORTS_MAX && extra > PSNAT_ECMP_EXTRA_PORTS_MAX / 2);
	assert(learned(dst_find(1)) == PSNAT_ECMP_TOP_PORTS);
	/* Later destinations still learn a few ports, and better ones replace worse. */
	assert(learned(dst_find(2000)) >= PSNAT_ECMP_FIRST_PORTS);
	for (u16 port = 5000; port < 5000 + PSNAT_ECMP_TOP_PORTS; port++)
		psnat_ecmp_record(&net, &key, port, 60000, false, true);
	for (unsigned int i = 0; i < dst_find(2000)->n_ports; i++)
		assert(dst_find(2000)->ports[i].port >= 5000);
	drain();
	puts("PASS: learned ports have a limit across all destinations");
}

static void test_no_memory(void)
{
	struct psnat_ecmp_dst_key key = dst_key(1);
	struct psnat_ecmp_cands cands;
	bool tracked, explore;

	fail_alloc = true;
	psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	assert(!dst_find(1) && atomic_read(&net.ecmp->dsts_active) == 0);

	fail_alloc = false;
	psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	fail_alloc = true;
	for (u16 port = 1000; port < 1100; port++)
		psnat_ecmp_record(&net, &key, port, 100000, false, true);
	assert(learned(dst_find(1)) == PSNAT_ECMP_FIRST_PORTS);
	assert(!psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands, &tracked, &explore));
	assert(tracked && explore && !cands.heap);

	fail_alloc = false;
	for (u16 port = 1000; port < 1016; port++)
		psnat_ecmp_record(&net, &key, port, 100000, false, true);
	fail_alloc = true;
	psnat_ecmp_record(&net, &key, 2000, 200000, false, true);
	assert(learned(dst_find(1)) == 16);
	assert(!psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands, &tracked, &explore));
	assert(tracked && explore && !cands.heap);
	fail_alloc = false;
	drain();
	puts("PASS: without memory, ECMP explores and keeps what it has learned");
}

/* A learned port is busy while the flow that measured it lives. */
static void test_many_long_lived_flows(void)
{
	enum { FLOWS = 300, LIFE = 300 * HZ, NEW_FLOWS = 20000 };
	static unsigned long busy[65536];
	struct psnat_ecmp_dst_key key = dst_key(1);
	unsigned int hits = 0, fallbacks = 0;

	for (int i = 0; i < NEW_FLOWS; i++) {
		struct psnat_ecmp_cands cands;
		bool tracked, explore, hit = false;
		unsigned int n;
		u16 port = 0;

		jiffies += LIFE / FLOWS;
		n = psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands, &tracked, &explore);
		assert(n <= PSNAT_ECMP_TOP_PORTS && !n == !cands.heap);
		for (unsigned int c = 0; c < n && !hit; c++) {
			port = psnat_ecmp_cand_next(&cands);
			hit = time_after_eq(jiffies, busy[port]);
		}
		kfree(cands.heap);
		while (!hit && (!port || time_before(jiffies, busy[port])))
			port = (u16)(1024 + get_random_u32() % 64512);
		busy[port] = jiffies + LIFE / 2 + get_random_u32() % LIFE;
		/* Every fourth port is on the fast path. */
		psnat_ecmp_record(&net, &key, port,
				  (port % 4 ? 140000 : 130000) + get_random_u32() % 2000, false, !hit);
		if (i >= NEW_FLOWS / 2) {
			hits += hit;
			fallbacks += n && !hit;
		}
	}
	assert(hits > NEW_FLOWS / 2 * 7 / 10);
	assert(fallbacks < NEW_FLOWS / 2 / 100);
	drain();
	puts("PASS: 300 long-lived flows to one destination leave a preferred port free");
}

static void test_many_destinations(void)
{
	enum { TRACKED = 20000 };
	struct psnat_ecmp_dst_key key = dst_key(1);
	unsigned int old = 0, recent = 0;
	int gen;

	for (u16 port = 1000; port < 1000 + PSNAT_ECMP_MIN_PORTS; port++)
		psnat_ecmp_record(&net, &key, port, 100000, false, true);
	for (u32 ip = 2; ip <= TRACKED; ip++) {
		key = dst_key(ip);
		psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	}
	for (u32 ip = 1; ip <= TRACKED; ip++)
		assert(dst_find(ip));

	/* A flood of others replaces those without enough measurements first, and of
	 * these the ones that were not used for the longest time.
	 */
	jiffies++;
	key = dst_key(2);
	psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	for (u32 ip = 500000; ip < 500000 + PSNAT_ECMP_DST_MAX - TRACKED + 2000; ip++) {
		key = dst_key(ip);
		psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	}
	assert(dst_find(2));
	for (u32 ip = 3; ip <= TRACKED; ip++)
		old += !dst_find(ip);
	for (u32 ip = 500000; ip < 500000 + PSNAT_ECMP_DST_MAX - TRACKED + 2000; ip++)
		recent += !dst_find(ip);
	assert(old > 1500 && recent < 100);
	for (u32 ip = 1000000; ip < 1000000 + 4 * PSNAT_ECMP_DST_MAX; ip++) {
		key = dst_key(ip);
		psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	}
	assert(atomic_read(&net.ecmp->dsts_active) <=
	       PSNAT_ECMP_DST_MAX + PSNAT_ECMP_DST_BUCKETS);
	assert(dst_find(1) && dst_find(1)->warmed);

	jiffies += PSNAT_ECMP_DST_IDLE_TTL;
	gen = atomic_read(&net.ecmp->gen);
	psnat_ecmp_sweep(&net, net.ecmp);
	assert(atomic_read(&net.ecmp->gen) != gen);
	assert(atomic_read(&net.ecmp->dsts_active) == 0 && live_allocs == 0);
	puts("PASS: ECMP tracks 20,000 destinations, and a flood does not replace a used one");
}

static struct psnat_ecmp_inflight_key flow_key(u32 ip, u16 port, u32 public_ip)
{
	struct psnat_ecmp_inflight_key key;

	memset(&key, 0, sizeof(key));
	key.remote_ip = ip;
	key.public_ip = public_ip;
	key.public_port = port;
	key.proto = port & 1 ? IPPROTO_UDP : 6;
	return key;
}

static void test_flows_being_timed(void)
{
	enum { PENDING = 20000 };
	struct psnat_ecmp_inflight_key key;
	bool explored;
	u64 t;

	/* Every reply finds its flow, however many wait. */
	for (u32 i = 0; i < PENDING; i++) {
		key = flow_key(i, (u16)i, 1);
		psnat_ecmp_inflight_put(&net, &key, i + 1, i & 2);
	}
	assert(net.reaper.pending && atomic_read(&net.ecmp->inflight_active) == PENDING);
	assert(atomic_read(&net.ecmp->udp_inflight_active) == PENDING / 2);
	for (u32 i = 0; i < PENDING; i++) {
		key = flow_key(i, (u16)i, 1);
		assert(!psnat_ecmp_inflight_pop(net.ecmp, &key, i + 2, &t, &explored));
		assert(psnat_ecmp_inflight_pop(net.ecmp, &key, i & 1 ? 0 : i + 1, &t, &explored));
		assert(explored == !!(i & 2) && t == ktime_get_ns());
		assert(!psnat_ecmp_inflight_pop(net.ecmp, &key, 0, &t, &explored));
	}
	assert(live_allocs == 0);

	/* The same tuple again, a lost address, and no memory. */
	key = flow_key(1, 1, 1);
	psnat_ecmp_inflight_put(&net, &key, 1, false);
	psnat_ecmp_inflight_put(&net, &key, 2, false);
	assert(live_allocs == 1);
	key = flow_key(1, 1, 2);
	psnat_ecmp_inflight_put(&net, &key, 3, false);
	psnat_ecmp_flush_ip(&net, 1);
	assert(live_allocs == 1 && atomic_read(&net.ecmp->inflight_active) == 1);
	assert(psnat_ecmp_inflight_pop(net.ecmp, &key, 3, &t, &explored));
	fail_alloc = true;
	psnat_ecmp_inflight_put(&net, &key, 3, false);
	fail_alloc = false;
	assert(live_allocs == 0 && atomic_read(&net.ecmp->inflight_active) == 0);

	/* Flows without a reply time out once. Newer ones stay. */
	for (u32 i = 0; i < 1000; i++) {
		key = flow_key(i, (u16)i, 1);
		psnat_ecmp_inflight_put(&net, &key, 1, false);
	}
	jiffies += PSNAT_ECMP_INFLIGHT_TIMEOUT - 1;
	key = flow_key(5000, 1, 1);
	psnat_ecmp_inflight_put(&net, &key, 1, false);
	psnat_ecmp_sweep(&net, net.ecmp);
	assert(net.stats.ecmp_timeouts.v == 0);
	jiffies++;
	psnat_ecmp_sweep(&net, net.ecmp);
	assert(net.stats.ecmp_timeouts.v == 1000 && live_allocs == 1);

	/* A flood stays within the limit and replaces the oldest ones. */
	for (u32 i = 0; i < 4 * PSNAT_ECMP_INFLIGHT_MAX; i++) {
		key = flow_key(10000 + i, 1, 1);
		psnat_ecmp_inflight_put(&net, &key, 1, false);
	}
	for (u32 i = 4 * PSNAT_ECMP_INFLIGHT_MAX - 1000; i < 4 * PSNAT_ECMP_INFLIGHT_MAX - 1; i++) {
		key = flow_key(10000 + i, 1, 1);
		assert(psnat_ecmp_inflight_pop(net.ecmp, &key, 1, &t, &explored));
	}
	key = flow_key(10000 + 4 * PSNAT_ECMP_INFLIGHT_MAX - 1, 1, 1);
	assert(atomic_read(&net.ecmp->inflight_active) <=
	       PSNAT_ECMP_INFLIGHT_MAX + PSNAT_ECMP_INFLIGHT_BUCKETS);
	assert(psnat_ecmp_inflight_pop(net.ecmp, &key, 1, &t, &explored));
	drain();
	puts("PASS: ECMP times 20,000 flows at once and counts each timeout once");
}

static void test_random_operations(void)
{
	for (int i = 0; i < 300000; i++) {
		struct psnat_ecmp_dst_key key = dst_key(1 + get_random_u32() % (i % 2 ? 20 : 3000));
		struct psnat_ecmp_inflight_key flow = flow_key(key.remote_ip, (u16)(get_random_u32() % 64), 1);
		struct psnat_ecmp_cands cands;
		bool tracked, explore;
		unsigned int n;
		u64 t;

		if (i % 50 == 0)
			jiffies += (unsigned long)(i / 100000) * HZ;
		fail_alloc = get_random_u32() % 5 == 0;
		n = psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands, &tracked, &explore);
		assert(n <= PSNAT_ECMP_TOP_PORTS && !n == !cands.heap);
		for (unsigned int c = 0; c < n; c++)
			assert(psnat_ecmp_cand_next(&cands));
		kfree(cands.heap);
		psnat_ecmp_inflight_put(&net, &flow, 1, false);
		if (get_random_u32() & 1)
			psnat_ecmp_inflight_pop(net.ecmp, &flow, get_random_u32() & 1, &t, &explore);
		if (i % 5000 == 0)
			psnat_ecmp_sweep(&net, net.ecmp);
		psnat_ecmp_record(&net, &key, (u16)(1024 + get_random_u32() % 2000), get_random_u32() % 200000,
				  get_random_u32() % 16 == 0, get_random_u32() & 1);
	}
	fail_alloc = false;
	assert(atomic_read(&net.ecmp->dsts_active) > 1000);
	drain();
	puts("PASS: ECMP eviction, expiry and failed allocations leak and corrupt nothing");
}

int main(void)
{
	memset(all_ports, 0xff, sizeof(all_ports));
	net.ecmp = psnat_ecmp_table_alloc();
	assert(net.ecmp);
	test_port_list_grows_on_demand();
	test_candidate_order();
	test_ports_expire();
	test_port_limit();
	test_no_memory();
	test_many_long_lived_flows();
	test_many_destinations();
	test_flows_being_timed();
	test_random_operations();
	free(net.ecmp);
	return 0;
}
