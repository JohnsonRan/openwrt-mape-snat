// SPDX-License-Identifier: GPL-2.0-only
/* Runs the ECMP learning code of kernel/psnat.c itself, which the Makefile
 * copies to ecmp_learning.h, with userspace stand-ins for the kernel API.
 */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16, __be16;
typedef uint32_t u32, __be32;
typedef uint64_t u64;
typedef struct { int v; } atomic_t;
typedef struct { bool held; } spinlock_t;

struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };

#define HLIST_HEAD(name) struct hlist_head name = { NULL }
#define hlist_entry_safe(ptr, type, member) \
	((ptr) ? (type *)((char *)(ptr) - offsetof(type, member)) : NULL)
#define hlist_for_each_entry(pos, head, member) \
	for (pos = hlist_entry_safe((head)->first, __typeof__(*pos), member); pos; \
	     pos = hlist_entry_safe(pos->member.next, __typeof__(*pos), member))
#define hlist_for_each_entry_safe(pos, n, head, member) \
	for (pos = hlist_entry_safe((head)->first, __typeof__(*pos), member); \
	     pos && ((n = pos->member.next), 1); \
	     pos = hlist_entry_safe(n, __typeof__(*pos), member))
#define hlist_empty(head) (!(head)->first)

#define HZ 250
#define IPPROTO_UDP 17
#define PSNAT_CLAIM_REAP_INTERVAL (HZ / 2)
#define likely(x) (x)
#define READ_ONCE(x) (x)
#define cond_resched() ((void)0)
#define delayed_work_pending(work) (*(work) != 0)
#define schedule_delayed_work(work, delay) ((void)(*(work) = (delay)))
#define U32_MAX UINT32_MAX
#define max(a, b) ((a) > (b) ? (a) : (b))
#define time_after_eq(a, b) ((long)((a) - (b)) >= 0)
#define time_before(a, b) ((long)((a) - (b)) < 0)
#define atomic_read(a) ((a)->v)
#define atomic_set(a, n) ((void)((a)->v = (n)))
#define atomic_inc(a) ((void)(a)->v++)
#define atomic_dec(a) ((void)(a)->v--)
#define atomic_inc_return(a) (++(a)->v)
#define atomic64_inc(a) ((void)(*(a))++)
#define smp_load_acquire(p) (*(p))
#define GFP_ATOMIC 0
#define GFP_KERNEL 0
#define __GFP_NOWARN 0
#define sort(base, n, size, cmp, swap) qsort(base, n, size, cmp)

static unsigned long jiffies = 1000000;
static unsigned int live_allocs;
static bool fail_alloc;

static void hlist_del(struct hlist_node *n)
{
	*n->pprev = n->next;
	if (n->next)
		n->next->pprev = n->pprev;
	n->next = NULL;
	n->pprev = NULL;
}

static void hlist_add_head(struct hlist_node *n, struct hlist_head *h)
{
	n->next = h->first;
	if (h->first)
		h->first->pprev = &n->next;
	h->first = n;
	n->pprev = &h->first;
}

static void spin_lock_init(spinlock_t *lock)
{
	lock->held = false;
}

static void spin_lock_bh(spinlock_t *lock)
{
	assert(!lock->held);
	lock->held = true;
}

static void spin_unlock_bh(spinlock_t *lock)
{
	assert(lock->held);
	lock->held = false;
}

static void *kcalloc(size_t n, size_t size, int flags)
{
	(void)flags;
	if (fail_alloc)
		return NULL;
	live_allocs++;
	return calloc(n, size);
}

#define kmalloc_array(n, size, flags) kcalloc(n, size, flags)
#define kmalloc(size, flags) kcalloc(1, size, flags)
#define kzalloc(size, flags) kcalloc(1, size, flags)
#define kvzalloc(size, flags) calloc(1, size)

static void kfree(void *p)
{
	if (!p)
		return;
	assert(live_allocs);
	live_allocs--;
	free(p);
}

static u32 rnd(void)
{
	static u32 x = 2463534242u;

	x ^= x << 13;
	x ^= x >> 17;
	return x ^= x << 5;
}

#define get_random_u32() rnd()
#define get_random_u32_below(n) (rnd() % (n))

static u64 ktime_get_ns(void)
{
	return (u64)jiffies * (1000000000 / HZ);
}

static u32 jhash(const void *key, size_t len, u32 seed)
{
	const u8 *p = key;

	while (len--)
		seed = (seed ^ *p++) * 16777619u;
	return seed ^ seed >> 15;
}

static bool psnat_port_test(const u8 *bits, u16 port)
{
	return bits[port / 8] & 1u << port % 8;
}

struct psnat_ecmp_table;
struct psnat_net {
	struct psnat_ecmp_table *ecmp;
	struct { u64 ecmp_samples, ecmp_timeouts; } stats;
	bool reap_stop;
	int reaper;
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
	assert(live_allocs == 0);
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

static void test_no_memory(void)
{
	struct psnat_ecmp_dst_key key = dst_key(1);
	struct psnat_ecmp_cand *cands = NULL;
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
	assert(tracked && explore && !cands);

	fail_alloc = false;
	for (u16 port = 1000; port < 1016; port++)
		psnat_ecmp_record(&net, &key, port, 100000, false, true);
	fail_alloc = true;
	psnat_ecmp_record(&net, &key, 2000, 200000, false, true);
	assert(learned(dst_find(1)) == 16);
	assert(!psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands, &tracked, &explore));
	assert(tracked && explore && !cands);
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
		struct psnat_ecmp_cand *cands = NULL;
		bool tracked, explore, hit = false;
		unsigned int n;
		u16 port = 0;

		jiffies += LIFE / FLOWS;
		n = psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands, &tracked, &explore);
		assert(n <= PSNAT_ECMP_TOP_PORTS && !n == !cands);
		for (unsigned int c = 0; c < n && !hit; c++) {
			port = cands[c].port;
			hit = time_after_eq(jiffies, busy[port]);
		}
		kfree(cands);
		while (!hit && (!port || time_before(jiffies, busy[port])))
			port = (u16)(1024 + rnd() % 64512);
		busy[port] = jiffies + LIFE / 2 + rnd() % LIFE;
		/* Every fourth port is on the fast path. */
		psnat_ecmp_record(&net, &key, port,
				  (port % 4 ? 140000 : 130000) + rnd() % 2000, false, !hit);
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

	for (u16 port = 1000; port < 1000 + PSNAT_ECMP_MIN_PORTS; port++)
		psnat_ecmp_record(&net, &key, port, 100000, false, true);
	for (u32 ip = 2; ip <= TRACKED; ip++) {
		key = dst_key(ip);
		psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	}
	for (u32 ip = 1; ip <= TRACKED; ip++)
		assert(dst_find(ip));

	/* A flood of others replaces those without enough measurements first. */
	for (u32 ip = 1000000; ip < 1000000 + 4 * PSNAT_ECMP_DST_MAX; ip++) {
		key = dst_key(ip);
		psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	}
	assert(atomic_read(&net.ecmp->dsts_active) <=
	       PSNAT_ECMP_DST_MAX + PSNAT_ECMP_DST_BUCKETS);
	assert(dst_find(1) && dst_find(1)->warmed);

	jiffies += PSNAT_ECMP_DST_IDLE_TTL;
	psnat_ecmp_sweep(&net, net.ecmp);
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
	assert(net.reaper && atomic_read(&net.ecmp->inflight_active) == PENDING);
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
	assert(net.stats.ecmp_timeouts == 0);
	jiffies++;
	psnat_ecmp_sweep(&net, net.ecmp);
	assert(net.stats.ecmp_timeouts == 1000 && live_allocs == 1);

	/* A flood stays within the limit. */
	for (u32 i = 0; i < 4 * PSNAT_ECMP_INFLIGHT_MAX; i++) {
		key = flow_key(10000 + i, 1, 1);
		psnat_ecmp_inflight_put(&net, &key, 1, false);
	}
	assert(atomic_read(&net.ecmp->inflight_active) <=
	       PSNAT_ECMP_INFLIGHT_MAX + PSNAT_ECMP_INFLIGHT_BUCKETS);
	assert(psnat_ecmp_inflight_pop(net.ecmp, &key, 1, &t, &explored));
	drain();
	puts("PASS: ECMP times 20,000 flows at once and counts each timeout once");
}

static void test_random_operations(void)
{
	for (int i = 0; i < 300000; i++) {
		struct psnat_ecmp_dst_key key = dst_key(1 + rnd() % (i % 2 ? 20 : 3000));
		struct psnat_ecmp_inflight_key flow = flow_key(key.remote_ip, (u16)(rnd() % 64), 1);
		struct psnat_ecmp_cand *cands = NULL;
		bool tracked, explore;
		unsigned int n;
		u64 t;

		if (i % 50 == 0)
			jiffies += (unsigned long)(i / 100000) * HZ;
		fail_alloc = rnd() % 5 == 0;
		n = psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands, &tracked, &explore);
		assert(n <= PSNAT_ECMP_TOP_PORTS && !n == !cands);
		for (unsigned int c = 0; c < n; c++)
			assert(cands[c].port);
		kfree(cands);
		psnat_ecmp_inflight_put(&net, &flow, 1, false);
		if (rnd() & 1)
			psnat_ecmp_inflight_pop(net.ecmp, &flow, rnd() & 1, &t, &explore);
		if (i % 5000 == 0)
			psnat_ecmp_sweep(&net, net.ecmp);
		psnat_ecmp_record(&net, &key, (u16)(1024 + rnd() % 2000), rnd() % 200000,
				  rnd() % 16 == 0, rnd() & 1);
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
	test_no_memory();
	test_many_long_lived_flows();
	test_many_destinations();
	test_flows_being_timed();
	test_random_operations();
	free(net.ecmp);
	return 0;
}
