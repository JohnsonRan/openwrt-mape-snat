// SPDX-License-Identifier: GPL-2.0-only
/* Userspace concurrency & lifecycle verification for the kernel pending-claim
 * state machine (128 x 8 bounded hash table, refcount/confirmed/dying
 * reclamation, Dekker-linearizable confirm-vs-retire recheck, and drain).
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "selector.h"

enum {
	CLAIM_BUCKETS = 128,
	CLAIM_WAYS = 8,
	N_PORTS = 1004,
	WORKERS = 16,
	BUDGET = 64,
};

struct mock_ct {
	atomic_int refcount;
	atomic_bool confirmed;
	atomic_bool dying;
	uint16_t assigned_port;
};

static atomic_int live_ct_allocs = 0;

static struct mock_ct *ct_alloc(void)
{
	struct mock_ct *ct = calloc(1, sizeof(*ct));

	assert(ct != NULL);
	atomic_init(&ct->refcount, 1); /* held by skb */
	atomic_init(&ct->confirmed, false);
	atomic_init(&ct->dying, false);
	atomic_fetch_add(&live_ct_allocs, 1);
	return ct;
}

static void ct_get(struct mock_ct *ct)
{
	int prev = atomic_fetch_add(&ct->refcount, 1);

	assert(prev >= 1);
}

static void ct_put(struct mock_ct *ct)
{
	if (!ct)
		return;
	int prev = atomic_fetch_sub(&ct->refcount, 1);

	assert(prev >= 1);
	if (prev == 1) {
		free(ct);
		atomic_fetch_sub(&live_ct_allocs, 1);
	}
}

struct claim_key {
	uint32_t remote_ip;
	uint32_t public_ip;
	uint16_t remote_port;
	uint16_t public_port;
	uint16_t zone_id;
	uint8_t proto;
	uint8_t pad;
};

struct claim_slot {
	struct claim_key key;
	struct mock_ct *ct;
};

struct claim_bucket {
	pthread_mutex_t lock;
	struct claim_slot slots[CLAIM_WAYS];
};

struct claim_table {
	uint32_t seed;
	atomic_int active;
	_Atomic uint64_t reaped;
	_Atomic uint64_t pending_hits;
	_Atomic uint64_t recheck_hits;
	_Atomic uint64_t overflow;
	struct claim_bucket buckets[CLAIM_BUCKETS];
};

static uint32_t claim_hash(const struct claim_table *t, const struct claim_key *k)
{
	const uint8_t *p = (const uint8_t *)k;
	uint32_t h = 2166136261u ^ t->seed;

	for (size_t i = 0; i < sizeof(*k); i++) {
		h ^= p[i];
		h *= 16777619u;
	}
	return h & (CLAIM_BUCKETS - 1);
}

static bool slot_stale(const struct claim_slot *slot)
{
	struct mock_ct *ct = slot->ct;

	return atomic_load(&ct->confirmed) || atomic_load(&ct->dying) ||
	       atomic_load(&ct->refcount) <= 1;
}

static void table_init(struct claim_table *t, uint32_t seed)
{
	memset(t, 0, sizeof(*t));
	t->seed = seed;
	atomic_init(&t->active, 0);
	for (int i = 0; i < CLAIM_BUCKETS; i++)
		assert(pthread_mutex_init(&t->buckets[i].lock, NULL) == 0);
}

static unsigned int sweep_bucket(struct claim_table *t, struct claim_bucket *b,
				 bool drain_all)
{
	struct mock_ct *to_put[CLAIM_WAYS];
	unsigned int n_put = 0;

	pthread_mutex_lock(&b->lock);
	for (int i = 0; i < CLAIM_WAYS; i++) {
		struct claim_slot *slot = &b->slots[i];

		if (!slot->ct)
			continue;
		if (drain_all || slot_stale(slot)) {
			to_put[n_put++] = slot->ct;
			slot->ct = NULL;
			atomic_fetch_sub(&t->active, 1);
		}
	}
	pthread_mutex_unlock(&b->lock);

	for (unsigned int i = 0; i < n_put; i++)
		ct_put(to_put[i]);
	if (n_put)
		atomic_fetch_add(&t->reaped, n_put);
	return n_put;
}

static void table_reap(struct claim_table *t)
{
	for (int b = 0; b < CLAIM_BUCKETS; b++)
		sweep_bucket(t, &t->buckets[b], false);
}

static void table_drain_destroy(struct claim_table *t)
{
	for (int b = 0; b < CLAIM_BUCKETS; b++) {
		sweep_bucket(t, &t->buckets[b], true);
		assert(pthread_mutex_destroy(&t->buckets[b].lock) == 0);
	}
	assert(atomic_load(&t->active) == 0);
}

static int claim_acquire(struct claim_table *t, const struct claim_key *key,
			 struct mock_ct *ct)
{
	struct mock_ct *to_put[CLAIM_WAYS];
	struct claim_bucket *b = &t->buckets[claim_hash(t, key)];
	unsigned int n_put = 0;
	int free_idx = -1;
	bool conflict = false;

	pthread_mutex_lock(&b->lock);
	for (int i = 0; i < CLAIM_WAYS; i++) {
		struct claim_slot *slot = &b->slots[i];

		if (!slot->ct) {
			if (free_idx < 0)
				free_idx = i;
			continue;
		}
		if (slot_stale(slot)) {
			to_put[n_put++] = slot->ct;
			slot->ct = NULL;
			atomic_fetch_sub(&t->active, 1);
			if (free_idx < 0)
				free_idx = i;
			continue;
		}
		if (memcmp(&slot->key, key, sizeof(*key)) == 0) {
			conflict = true;
			break;
		}
	}
	if (!conflict && free_idx >= 0) {
		struct claim_slot *slot = &b->slots[free_idx];

		ct_get(ct);
		slot->key = *key;
		slot->ct = ct;
		atomic_fetch_add(&t->active, 1);
	}
	pthread_mutex_unlock(&b->lock);

	for (unsigned int i = 0; i < n_put; i++)
		ct_put(to_put[i]);
	if (n_put)
		atomic_fetch_add(&t->reaped, n_put);
	if (conflict) {
		atomic_fetch_add(&t->pending_hits, 1);
		return -1;
	}
	if (free_idx < 0) {
		atomic_fetch_add(&t->overflow, 1);
		return -1;
	}
	return 0;
}

static void claim_release(struct claim_table *t, const struct claim_key *key,
			  struct mock_ct *ct)
{
	struct claim_bucket *b = &t->buckets[claim_hash(t, key)];
	struct mock_ct *to_put = NULL;

	pthread_mutex_lock(&b->lock);
	for (int i = 0; i < CLAIM_WAYS; i++) {
		struct claim_slot *slot = &b->slots[i];

		if (slot->ct == ct && memcmp(&slot->key, key, sizeof(*key)) == 0) {
			to_put = slot->ct;
			slot->ct = NULL;
			atomic_fetch_sub(&t->active, 1);
			break;
		}
	}
	pthread_mutex_unlock(&b->lock);
	if (to_put)
		ct_put(to_put);
}

struct mock_conntrack_db {
	pthread_mutex_t lock;
	bool taken[65536];
};

static bool tuple_taken(struct mock_conntrack_db *db, uint16_t port)
{
	bool res;

	pthread_mutex_lock(&db->lock);
	res = db->taken[port];
	pthread_mutex_unlock(&db->lock);
	return res;
}

static void confirm_flow(struct mock_conntrack_db *db, struct mock_ct *ct, uint16_t port)
{
	pthread_mutex_lock(&db->lock);
	assert(!db->taken[port]); /* no confirmed clash allowed */
	db->taken[port] = true;
	ct->assigned_port = port;
	atomic_store(&ct->confirmed, true);
	pthread_mutex_unlock(&db->lock);
}

struct hook_ctx {
	struct claim_table *claims;
	struct mock_conntrack_db *db;
	struct mock_ct *ct;
	struct claim_key key;
};

static struct claim_key make_key(uint16_t port)
{
	struct claim_key k = {
		.remote_ip = 0xc6336401u,
		.public_ip = 0xc0000201u,
		.remote_port = 443,
		.public_port = port,
		.zone_id = 0,
		.proto = 6,
	};
	return k;
}

static int try_claim(unsigned short port, void *data)
{
	struct hook_ctx *c = data;

	if (tuple_taken(c->db, port))
		return 1;
	struct claim_key k = make_key(port);

	if (claim_acquire(c->claims, &k, c->ct))
		return 1;
	if (tuple_taken(c->db, port)) {
		atomic_fetch_add(&c->claims->recheck_hits, 1);
		claim_release(c->claims, &k, c->ct);
		return 1;
	}
	c->key = k;
	return 0;
}

struct storm_arg {
	pthread_barrier_t *barrier;
	struct claim_table *claims;
	struct mock_conntrack_db *db;
	const unsigned short *ports;
	const unsigned short *order;
	atomic_uint *ticket;
	struct mock_ct *ct;
	unsigned short chosen;
};

static void *storm_worker(void *arg)
{
	struct storm_arg *w = arg;
	struct hook_ctx ctx = { .claims = w->claims, .db = w->db, .ct = w->ct };

	pthread_barrier_wait(w->barrier);
	unsigned int start = atomic_fetch_add(w->ticket, 1) % N_PORTS;
	enum psnat_result rc = psnat_select_order(w->ports, w->order, N_PORTS,
						start, BUDGET, try_claim, &ctx,
						&w->chosen);
	assert(rc == PSNAT_FOUND);
	return NULL;
}

static void test_concurrent_storm(void)
{
	struct claim_table claims;
	struct mock_conntrack_db db = { .lock = PTHREAD_MUTEX_INITIALIZER };
	unsigned short ports[N_PORTS], order[N_PORTS];
	struct storm_arg args[WORKERS] = { 0 };
	pthread_t threads[WORKERS];
	pthread_barrier_t barrier;
	atomic_uint ticket = 0;
	bool seen[65536] = { 0 };

	table_init(&claims, 0x12345678u);
	assert(psnat_build_hybrid_order(order, N_PORTS, 16) == N_PORTS);
	for (unsigned int i = 0; i < N_PORTS; i++)
		ports[i] = (unsigned short)(1248 + i);
	/* Pre-confirm the first 13 stride slots to force contention. */
	for (unsigned int i = 0; i < 13; i++)
		db.taken[ports[(i * psnat_stride(N_PORTS)) % N_PORTS]] = true;

	assert(pthread_barrier_init(&barrier, NULL, WORKERS) == 0);
	for (int i = 0; i < WORKERS; i++) {
		args[i].barrier = &barrier;
		args[i].claims = &claims;
		args[i].db = &db;
		args[i].ports = ports;
		args[i].order = order;
		args[i].ticket = &ticket;
		args[i].ct = ct_alloc();
		assert(pthread_create(&threads[i], NULL, storm_worker, &args[i]) == 0);
	}
	for (int i = 0; i < WORKERS; i++)
		assert(pthread_join(threads[i], NULL) == 0);
	assert(pthread_barrier_destroy(&barrier) == 0);

	for (int i = 0; i < WORKERS; i++) {
		assert(!seen[args[i].chosen]);
		seen[args[i].chosen] = true;
		confirm_flow(&db, args[i].ct, args[i].chosen);
		ct_put(args[i].ct); /* skb freed after confirmation */
	}

	/* Reap should reclaim all confirmed entries and drop all claim refs. */
	table_reap(&claims);
	assert(atomic_load(&claims.active) == 0);
	table_drain_destroy(&claims);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: 16-thread claim storm has zero duplicates and zero ref leaks");
}

struct race_ctx {
	struct claim_table *claims;
	struct mock_conntrack_db *db;
	struct mock_ct *ct_a;
	struct mock_ct *ct_b;
	pthread_mutex_t mu;
	pthread_cond_t cv;
	int stage;
	unsigned short b_port;
};

static int race_busy_b(unsigned short port, void *data)
{
	struct race_ctx *r = data;

	/* Step 1: initial lockless check while A is still unconfirmed. */
	if (tuple_taken(r->db, port))
		return 1;

	/* Wait after Step 1 for A to confirm port 2000 before B acquires. */
	if (port == 2000) {
		pthread_mutex_lock(&r->mu);
		r->stage = 1; /* tell A we passed Step 1 */
		pthread_cond_broadcast(&r->cv);
		while (r->stage < 2)
			pthread_cond_wait(&r->cv, &r->mu);
		pthread_mutex_unlock(&r->mu);
	}

	struct claim_key k = make_key(port);

	if (claim_acquire(r->claims, &k, r->ct_b))
		return 1;

	/* Step 3: post-claim recheck must catch A's newly confirmed port! */
	if (tuple_taken(r->db, port)) {
		atomic_fetch_add(&r->claims->recheck_hits, 1);
		claim_release(r->claims, &k, r->ct_b);
		return 1;
	}
	return 0;
}

static void *race_thread_b(void *arg)
{
	struct race_ctx *r = arg;
	const unsigned short ports[2] = { 2000, 2001 };
	const unsigned short order[2] = { 0, 1 };

	assert(psnat_select_order(ports, order, 2, 0, 2, race_busy_b, r,
				 &r->b_port) == PSNAT_FOUND);
	return NULL;
}

static void test_confirm_vs_retire_race(void)
{
	struct claim_table claims;
	struct mock_conntrack_db db = { .lock = PTHREAD_MUTEX_INITIALIZER };
	struct race_ctx r = {
		.claims = &claims,
		.db = &db,
		.ct_a = ct_alloc(),
		.ct_b = ct_alloc(),
		.mu = PTHREAD_MUTEX_INITIALIZER,
		.cv = PTHREAD_COND_INITIALIZER,
	};
	pthread_t tb;
	struct claim_key ka = make_key(2000);

	table_init(&claims, 0x99u);
	assert(claim_acquire(&claims, &ka, r.ct_a) == 0);

	assert(pthread_create(&tb, NULL, race_thread_b, &r) == 0);
	pthread_mutex_lock(&r.mu);
	while (r.stage < 1)
		pthread_cond_wait(&r.cv, &r.mu);
	/* A now confirms 2000 AFTER B already passed Step 1! */
	confirm_flow(&db, r.ct_a, 2000);
	r.stage = 2;
	pthread_cond_broadcast(&r.cv);
	pthread_mutex_unlock(&r.mu);

	assert(pthread_join(tb, NULL) == 0);
	/* B saw A's stale claim, retired it, caught A in Step 3 recheck,
	 * released B's transient claim on 2000, and selected 2001! */
	assert(r.b_port == 2001);
	assert(atomic_load(&claims.recheck_hits) == 1);
	assert(atomic_load(&claims.active) == 1); /* only B's claim on 2001 */

	ct_put(r.ct_a);
	ct_put(r.ct_b);
	table_drain_destroy(&claims);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: confirm-vs-retire race retired stale slot and recheck prevented duplicate");
}

static void test_claim_lifetime_and_overflow(void)
{
	struct claim_table claims;
	struct mock_conntrack_db db = { .lock = PTHREAD_MUTEX_INITIALIZER };
	struct claim_key k = make_key(3000);

	table_init(&claims, 0x42u);

	/* 1. Aborted flow (skb dropped before confirm -> refcount == 1). */
	struct mock_ct *ct_abort = ct_alloc();

	assert(claim_acquire(&claims, &k, ct_abort) == 0);
	ct_put(ct_abort); /* skb dropped; only claim table holds ref (== 1) */
	assert(atomic_load(&live_ct_allocs) == 1);
	struct mock_ct *ct_reuse = ct_alloc();

	assert(claim_acquire(&claims, &k, ct_reuse) == 0);
	assert(atomic_load(&live_ct_allocs) == 1); /* ct_abort freed on sweep */
	assert(atomic_load(&claims.reaped) == 1);

	/* 2. Dying flow immediate reclaim even with skb still holding ref. */
	atomic_store(&ct_reuse->dying, true);
	struct mock_ct *ct_dying_next = ct_alloc();

	assert(claim_acquire(&claims, &k, ct_dying_next) == 0);
	ct_put(ct_reuse);
	assert(atomic_load(&live_ct_allocs) == 1);

	/* 3. Repeated sweeps must not evict a live, delayed skb. */
	struct mock_ct *ct_waiter = ct_alloc();

	for (int i = 0; i < 3; i++)
		table_reap(&claims);
	assert(claim_acquire(&claims, &k, ct_waiter) != 0);
	ct_put(ct_dying_next);
	assert(claim_acquire(&claims, &k, ct_waiter) == 0);
	ct_put(ct_waiter);
	table_reap(&claims);
	assert(atomic_load(&claims.active) == 0);
	assert(atomic_load(&live_ct_allocs) == 0);

	/* 4. Bucket overflow (> CLAIM_WAYS colliding in one bucket). */
	struct mock_ct *held[CLAIM_WAYS + 2];
	uint32_t target_bucket = 7;
	uint16_t port = 4000;
	int found = 0;

	while (found < CLAIM_WAYS + 2) {
		struct claim_key cand = make_key(port++);

		if (claim_hash(&claims, &cand) == target_bucket) {
			held[found] = ct_alloc();
			int rc = claim_acquire(&claims, &cand, held[found]);

			assert((rc == 0) == (found < CLAIM_WAYS));
			assert(atomic_load(&held[found]->refcount) == (found < CLAIM_WAYS ? 2 : 1));
			found++;
		}
	}
	assert(atomic_load(&claims.overflow) == 2);
	assert(atomic_load(&claims.active) == CLAIM_WAYS);

	/* A full bucket must skip the candidate, not select it unclaimed. */
	unsigned short ports[] = { port - 1, port }, order[] = { 0, 1 }, selected;
	struct hook_ctx ctx = { .claims = &claims, .db = &db, .ct = held[CLAIM_WAYS] };

	struct claim_key next = make_key(ports[1]);
	while (claim_hash(&claims, &next) == target_bucket)
		next = make_key(++ports[1]);
	assert(psnat_select_order(ports, order, 2, 0, 2, try_claim, &ctx, &selected) == PSNAT_FOUND);
	assert(selected == ports[1] && atomic_load(&claims.overflow) == 3);
	claim_release(&claims, &ctx.key, ctx.ct);

	for (int i = 0; i < found; i++)
		ct_put(held[i]);
	assert(atomic_load(&live_ct_allocs) == CLAIM_WAYS);

	/* 5. Teardown drain releases 100% of remaining refs. */
	table_drain_destroy(&claims);
	assert(atomic_load(&live_ct_allocs) == 0);
	assert(!tuple_taken(&db, 3000));
	puts("PASS: abort, dying, delayed confirmation, bucket overflow fallback and teardown drain");
}

int main(void)
{
	test_concurrent_storm();
	test_confirm_vs_retire_race();
	test_claim_lifetime_and_overflow();
	return 0;
}
