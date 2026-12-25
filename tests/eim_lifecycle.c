// SPDX-License-Identifier: GPL-2.0-only
/* Userspace concurrency & lifecycle verification for the soft UDP EIM state
 * machine (512 x 4 bounded table, Pass 1/Pass 2 selection, concurrent first-flow
 * convergence, assured eviction protection, anchor replacement, migration,
 * unconfirmed-grace anti-deadlock, confirmed longevity, and drain).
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

#include "psnat_uapi.h"
#include "selector.h"

enum {
	CLAIM_BUCKETS = 128,
	CLAIM_WAYS = 8,
	EIM_BUCKETS = 512,
	EIM_WAYS = 4,
	EIM_ANCHORS = 64,
	EIM_IDLE_TTL = 120,
	EIM_UNCONFIRMED_GRACE = 2,
	WORKERS = 16,
};

struct mock_ct {
	atomic_int refcount;
	atomic_bool confirmed;
	atomic_bool assured;
	atomic_bool dying;
	uint64_t expires_at;
};

static atomic_int live_ct_allocs = 0;

static struct mock_ct *ct_alloc(void)
{
	struct mock_ct *ct = calloc(1, sizeof(*ct));

	assert(ct != NULL);
	atomic_init(&ct->refcount, 1); /* held by skb */
	atomic_init(&ct->confirmed, false);
	atomic_init(&ct->assured, false);
	atomic_init(&ct->dying, false);
	ct->expires_at = 0;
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
	struct claim_bucket buckets[CLAIM_BUCKETS];
};

struct eim_key {
	uint32_t src_ip;
	uint32_t public_ip;
	uint16_t src_port;
	uint16_t zone_id;
	uint8_t proto;
	uint8_t pad[3];
};

struct eim_slot {
	struct eim_key key;
	uint16_t public_port;
	uint16_t pad;
	uint64_t last_used;	/* last new flow, for eviction */
	uint64_t last_live;	/* last time a flow existed, for expiry */
	struct mock_ct *anchors[EIM_ANCHORS];
	uint64_t anchor_born[EIM_ANCHORS];
};

struct eim_bucket {
	pthread_mutex_t lock;
	struct eim_slot slots[EIM_WAYS];
};

struct eim_table {
	uint32_t seed;
	atomic_int active;
	atomic_int port_use[65536];
	atomic_uint_fast64_t evictions;
	struct eim_bucket buckets[EIM_BUCKETS];
};

static uint32_t hash_bytes(const void *buf, size_t len, uint32_t seed, uint32_t mask)
{
	const uint8_t *p = buf;
	uint32_t h = 2166136261u ^ seed;

	for (size_t i = 0; i < len; i++) {
		h ^= p[i];
		h *= 16777619u;
	}
	return h & mask;
}

static bool claim_stale(const struct claim_slot *slot)
{
	struct mock_ct *ct = slot->ct;

	return atomic_load(&ct->confirmed) || atomic_load(&ct->dying) ||
	       atomic_load(&ct->refcount) <= 1;
}

static void claim_table_init(struct claim_table *t, uint32_t seed)
{
	memset(t, 0, sizeof(*t));
	t->seed = seed;
	atomic_init(&t->active, 0);
	for (int i = 0; i < CLAIM_BUCKETS; i++)
		assert(pthread_mutex_init(&t->buckets[i].lock, NULL) == 0);
}

static unsigned int claim_sweep(struct claim_table *t, bool drain_all)
{
	unsigned int total = 0;

	for (int b = 0; b < CLAIM_BUCKETS; b++) {
		struct claim_bucket *bk = &t->buckets[b];
		struct mock_ct *to_put[CLAIM_WAYS];
		unsigned int n_put = 0;

		pthread_mutex_lock(&bk->lock);
		for (int i = 0; i < CLAIM_WAYS; i++) {
			struct claim_slot *slot = &bk->slots[i];

			if (!slot->ct)
				continue;
			if (drain_all || claim_stale(slot)) {
				to_put[n_put++] = slot->ct;
				slot->ct = NULL;
				atomic_fetch_sub(&t->active, 1);
			}
		}
		pthread_mutex_unlock(&bk->lock);
		for (unsigned int i = 0; i < n_put; i++)
			ct_put(to_put[i]);
		total += n_put;
	}
	return total;
}

static void claim_table_destroy(struct claim_table *t)
{
	claim_sweep(t, true);
	for (int b = 0; b < CLAIM_BUCKETS; b++)
		assert(pthread_mutex_destroy(&t->buckets[b].lock) == 0);
	assert(atomic_load(&t->active) == 0);
}

static int claim_acquire(struct claim_table *t, const struct claim_key *key,
			 struct mock_ct *ct)
{
	struct mock_ct *to_put[CLAIM_WAYS];
	struct claim_bucket *bk = &t->buckets[hash_bytes(key, sizeof(*key), t->seed, CLAIM_BUCKETS - 1)];
	unsigned int n_put = 0;
	int free_idx = -1;
	bool conflict = false;

	pthread_mutex_lock(&bk->lock);
	for (int i = 0; i < CLAIM_WAYS; i++) {
		struct claim_slot *slot = &bk->slots[i];

		if (!slot->ct) {
			if (free_idx < 0)
				free_idx = i;
			continue;
		}
		if (claim_stale(slot)) {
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
		ct_get(ct);
		bk->slots[free_idx].key = *key;
		bk->slots[free_idx].ct = ct;
		atomic_fetch_add(&t->active, 1);
	}
	pthread_mutex_unlock(&bk->lock);

	for (unsigned int i = 0; i < n_put; i++)
		ct_put(to_put[i]);
	return (conflict || free_idx < 0) ? -1 : 0;
}

static bool eim_anchor_dead(struct mock_ct *ct, uint64_t born, uint64_t now)
{
	if (atomic_load(&ct->dying) || atomic_load(&ct->refcount) <= 1)
		return true;
	return !atomic_load(&ct->confirmed) && now >= born + EIM_UNCONFIRMED_GRACE;
}

static bool eim_slot_prune_locked(struct eim_slot *slot, uint64_t now,
				  struct mock_ct **to_put, unsigned int *n_put)
{
	bool live = false;

	for (int a = 0; a < EIM_ANCHORS; a++) {
		struct mock_ct *ct = slot->anchors[a];

		if (!ct)
			continue;
		if (eim_anchor_dead(ct, slot->anchor_born[a], now)) {
			to_put[(*n_put)++] = ct;
			slot->anchors[a] = NULL;
		} else {
			live = true;
		}
	}
	if (live)
		slot->last_live = now;
	return live;
}

static void eim_slot_clear_locked(struct eim_table *eim, struct eim_slot *slot,
				  struct mock_ct **to_put, unsigned int *n_put)
{
	for (int a = 0; a < EIM_ANCHORS; a++) {
		if (slot->anchors[a]) {
			to_put[(*n_put)++] = slot->anchors[a];
			slot->anchors[a] = NULL;
		}
	}
	if (slot->public_port) {
		atomic_fetch_sub(&eim->port_use[slot->public_port], 1);
		atomic_fetch_sub(&eim->active, 1);
		slot->public_port = 0;
	}
}

static void eim_table_init(struct eim_table *eim, uint32_t seed)
{
	memset(eim, 0, sizeof(*eim));
	eim->seed = seed;
	atomic_init(&eim->active, 0);
	atomic_init(&eim->evictions, 0);
	for (int i = 0; i < EIM_BUCKETS; i++)
		assert(pthread_mutex_init(&eim->buckets[i].lock, NULL) == 0);
}

static void eim_sweep(struct eim_table *eim, uint64_t now, bool drain_all)
{
	for (int b = 0; b < EIM_BUCKETS; b++) {
		struct eim_bucket *bk = &eim->buckets[b];
		struct mock_ct *to_put[EIM_WAYS * EIM_ANCHORS + 1];
		unsigned int n_put = 0;

		pthread_mutex_lock(&bk->lock);
		for (int i = 0; i < EIM_WAYS; i++) {
			struct eim_slot *slot = &bk->slots[i];

			if (!slot->public_port)
				continue;
			if (drain_all) {
				eim_slot_clear_locked(eim, slot, to_put, &n_put);
			} else if (!eim_slot_prune_locked(slot, now, to_put, &n_put) &&
				   now >= slot->last_live + EIM_IDLE_TTL) {
				eim_slot_clear_locked(eim, slot, to_put, &n_put);
			}
		}
		pthread_mutex_unlock(&bk->lock);
		for (unsigned int i = 0; i < n_put; i++)
			ct_put(to_put[i]);
	}
}

static void assert_eim_invariants(struct eim_table *eim)
{
	int port_sum = 0;

	for (int p = 0; p < 65536; p++) {
		int u = atomic_load(&eim->port_use[p]);

		assert(u >= 0);
		port_sum += u;
	}
	assert(port_sum == atomic_load(&eim->active));
}

static void eim_table_destroy(struct eim_table *eim)
{
	assert_eim_invariants(eim);
	eim_sweep(eim, 0, true);
	for (int b = 0; b < EIM_BUCKETS; b++)
		assert(pthread_mutex_destroy(&eim->buckets[b].lock) == 0);
	assert(atomic_load(&eim->active) == 0);
	for (int p = 0; p < 65536; p++)
		assert(atomic_load(&eim->port_use[p]) == 0);
}

static bool eim_lookup(struct eim_table *eim, const struct eim_key *key,
		       uint64_t now, uint16_t *port_out)
{
	struct eim_bucket *bk = &eim->buckets[hash_bytes(key, sizeof(*key), eim->seed, EIM_BUCKETS - 1)];
	struct mock_ct *to_put[EIM_WAYS * EIM_ANCHORS + 1];
	unsigned int n_put = 0;
	bool found = false;

	pthread_mutex_lock(&bk->lock);
	for (int i = 0; i < EIM_WAYS; i++) {
		struct eim_slot *slot = &bk->slots[i];

		if (!slot->public_port)
			continue;
		if (!eim_slot_prune_locked(slot, now, to_put, &n_put) &&
		    now >= slot->last_live + EIM_IDLE_TTL) {
			eim_slot_clear_locked(eim, slot, to_put, &n_put);
			continue;
		}
		if (memcmp(&slot->key, key, sizeof(*key)) == 0) {
			*port_out = slot->public_port;
			found = true;
			break;
		}
	}
	pthread_mutex_unlock(&bk->lock);

	for (unsigned int i = 0; i < n_put; i++)
		ct_put(to_put[i]);
	return found;
}

static int eim_anchor_tier(struct mock_ct *ct)
{
	if (!atomic_load(&ct->confirmed))
		return 0;
	if (!atomic_load(&ct->assured))
		return 1;
	return 2;
}

static bool eim_slot_assured_locked(const struct eim_slot *slot)
{
	for (int a = 0; a < EIM_ANCHORS; a++) {
		struct mock_ct *ct = slot->anchors[a];

		if (ct && atomic_load(&ct->assured))
			return true;
	}
	return false;
}

static bool eim_slot_add_anchor(struct eim_slot *slot, struct mock_ct *ct,
				uint64_t now, struct mock_ct **to_put,
				unsigned int *n_put)
{
	int victim = -1;
	int victim_tier = 0;
	uint64_t victim_exp = 0;

	eim_slot_prune_locked(slot, now, to_put, n_put);
	for (int a = 0; a < EIM_ANCHORS; a++) {
		if (!slot->anchors[a]) {
			ct_get(ct);
			slot->anchors[a] = ct;
			slot->anchor_born[a] = now;
			return true;
		}
	}

	/* An assured flow keeps its place, even if the new one is not tracked. */
	for (int a = 0; a < EIM_ANCHORS; a++) {
		int tier = eim_anchor_tier(slot->anchors[a]);
		uint64_t exp = tier > 0 ? slot->anchors[a]->expires_at : 0;

		if (tier < 2 &&
		    (victim < 0 || tier < victim_tier ||
		     (tier == victim_tier &&
		      (exp < victim_exp ||
		       (exp == victim_exp &&
			slot->anchor_born[a] < slot->anchor_born[victim]))))) {
			victim = a;
			victim_tier = tier;
			victim_exp = exp;
		}
	}
	if (victim < 0)
		return false;

	to_put[(*n_put)++] = slot->anchors[victim];
	ct_get(ct);
	slot->anchors[victim] = ct;
	slot->anchor_born[victim] = now;
	return true;
}

static uint16_t eim_publish(struct eim_table *eim, const struct eim_key *key,
			    uint16_t port, struct mock_ct *ct, uint64_t now,
			    bool force_update, const uint8_t *allowed_bits,
			    bool *anchored)
{
	struct eim_bucket *bk = &eim->buckets[hash_bytes(key, sizeof(*key), eim->seed, EIM_BUCKETS - 1)];
	struct mock_ct *to_put[EIM_WAYS * EIM_ANCHORS + 1];
	unsigned int n_put = 0;
	int match_idx = -1, free_idx = -1, idle_victim = -1, unassured_victim = -1;
	uint16_t result = port;
	bool evicted = false;

	*anchored = false;
	pthread_mutex_lock(&bk->lock);
	for (int i = 0; i < EIM_WAYS; i++) {
		struct eim_slot *slot = &bk->slots[i];
		bool live;

		if (!slot->public_port) {
			if (free_idx < 0)
				free_idx = i;
			continue;
		}
		live = eim_slot_prune_locked(slot, now, to_put, &n_put);
		if (!live && now >= slot->last_live + EIM_IDLE_TTL) {
			eim_slot_clear_locked(eim, slot, to_put, &n_put);
			if (free_idx < 0)
				free_idx = i;
			continue;
		}
		if (memcmp(&slot->key, key, sizeof(*key)) == 0) {
			match_idx = i;
			continue;
		}
		if (!live) {
			if (idle_victim < 0 || slot->last_live < bk->slots[idle_victim].last_live)
				idle_victim = i;
		} else if (!eim_slot_assured_locked(slot)) {
			if (unassured_victim < 0 || slot->last_used < bk->slots[unassured_victim].last_used)
				unassured_victim = i;
		}
	}

	if (match_idx >= 0) {
		struct eim_slot *slot = &bk->slots[match_idx];

		if (slot->public_port == port) {
			slot->last_used = now;
			slot->last_live = now;
			*anchored = eim_slot_add_anchor(slot, ct, now, to_put, &n_put);
		} else if (force_update &&
			   (!allowed_bits || !psnat_port_test(allowed_bits, slot->public_port))) {
			eim_slot_clear_locked(eim, slot, to_put, &n_put);
			slot->key = *key;
			slot->public_port = port;
			slot->last_used = now;
			slot->last_live = now;
			atomic_fetch_add(&eim->port_use[port], 1);
			atomic_fetch_add(&eim->active, 1);
			*anchored = eim_slot_add_anchor(slot, ct, now, to_put, &n_put);
		} else if (allowed_bits && psnat_port_test(allowed_bits, slot->public_port)) {
			slot->last_used = now;
			slot->last_live = now;
			result = slot->public_port;
		}
	} else {
		int idx = free_idx >= 0 ? free_idx :
			  (idle_victim >= 0 ? idle_victim : unassured_victim);

		if (idx >= 0) {
			struct eim_slot *slot = &bk->slots[idx];

			if (free_idx < 0) {
				eim_slot_clear_locked(eim, slot, to_put, &n_put);
				evicted = true;
			}
			slot->key = *key;
			slot->public_port = port;
			slot->last_used = now;
			slot->last_live = now;
			atomic_fetch_add(&eim->port_use[port], 1);
			atomic_fetch_add(&eim->active, 1);
			*anchored = eim_slot_add_anchor(slot, ct, now, to_put, &n_put);
		}
	}
	pthread_mutex_unlock(&bk->lock);

	for (unsigned int i = 0; i < n_put; i++)
		ct_put(to_put[i]);
	if (evicted)
		atomic_fetch_add(&eim->evictions, 1);
	return result;
}

struct tuple_db {
	pthread_mutex_t lock;
	bool taken[8][65536];
};

enum eim_filter {
	EIM_ANY = 0,
	EIM_FREE_ONLY,
	EIM_USED_ONLY,
};

struct cand_ctx {
	struct claim_table *claims;
	struct eim_table *eim;
	struct tuple_db *db;
	struct mock_ct *ct;
	uint8_t dst_idx;
	enum eim_filter eim_filter;
	uint16_t skip_port1;
	uint16_t skip_port2;
	unsigned int probes_used;
	unsigned int probe_limit;
	unsigned int eim_skipped;
	bool budget_capped;
};

static bool db_taken(struct tuple_db *db, uint8_t dst_idx, uint16_t port)
{
	bool res;

	pthread_mutex_lock(&db->lock);
	res = db->taken[dst_idx][port];
	pthread_mutex_unlock(&db->lock);
	return res;
}

static int try_claim(unsigned short port, void *data)
{
	struct cand_ctx *c = data;

	if (port == c->skip_port1 || port == c->skip_port2)
		return 1;
	if (c->eim_filter != EIM_ANY && c->eim) {
		bool used = atomic_load(&c->eim->port_use[port]) > 0;

		if (c->eim_filter == EIM_FREE_ONLY && used) {
			c->eim_skipped++;
			return 1;
		}
		if (c->eim_filter == EIM_USED_ONLY && !used)
			return 1;
	}
	if (c->probe_limit && c->probes_used >= c->probe_limit) {
		c->budget_capped = true;
		return 1;
	}
	c->probes_used++;
	if (db_taken(c->db, c->dst_idx, port))
		return 1;
	struct claim_key k = {
		.remote_ip = 0xc6336401u + c->dst_idx,
		.public_ip = 0xc0000201u,
		.remote_port = (uint16_t)(9000 + c->dst_idx),
		.public_port = port,
		.proto = 17,
	};

	if (claim_acquire(c->claims, &k, c->ct))
		return 1;
	if (db_taken(c->db, c->dst_idx, port))
		return 1;
	return 0;
}

static struct eim_key make_eim_key(uint32_t src_ip, uint16_t src_port)
{
	struct eim_key k;

	memset(&k, 0, sizeof(k));
	k.src_ip = src_ip;
	k.public_ip = 0xc0000201u;
	k.src_port = src_port;
	k.proto = 17;
	return k;
}

static uint16_t simulate_flow(struct claim_table *claims, struct eim_table *eim,
			      struct tuple_db *db, const unsigned short *ports,
			      const unsigned short *order, unsigned int count,
			      const uint8_t *port_bits, atomic_uint *ticket,
			      uint32_t src_ip, uint16_t src_port, uint8_t dst_idx,
			      uint64_t now, struct mock_ct **ct_out, bool *was_hit)
{
	struct mock_ct *ct = ct_alloc();
	struct eim_key ek = make_eim_key(src_ip, src_port);
	struct cand_ctx ctx = {
		.claims = claims,
		.eim = eim,
		.db = db,
		.ct = ct,
		.dst_idx = dst_idx,
		.eim_filter = EIM_ANY,
		.probe_limit = count,
	};
	unsigned short port = 0;
	uint16_t cached = 0;
	enum psnat_result rc = PSNAT_BUDGET;
	bool hit = false, conflict = false, force_update = false, anchored = false;

	if (eim_lookup(eim, &ek, now, &cached)) {
		if (psnat_port_test(port_bits, cached)) {
			if (!try_claim(cached, &ctx)) {
				port = cached;
				rc = PSNAT_FOUND;
				hit = true;
			} else {
				ctx.skip_port1 = cached;
				conflict = true;
			}
		} else {
			force_update = true;
		}
	}

	if (rc != PSNAT_FOUND) {
		unsigned int start = atomic_fetch_add(ticket, 1) % count;

		ctx.eim_filter = EIM_FREE_ONLY;
		ctx.eim_skipped = 0;
		rc = psnat_select_order(ports, order, count, start, count, try_claim, &ctx, &port);
		if (rc != PSNAT_FOUND && ctx.eim_skipped) {
			if (ctx.probes_used >= ctx.probe_limit) {
				ctx.budget_capped = true;
			} else {
				ctx.eim_filter = EIM_USED_ONLY;
				rc = psnat_select_order(ports, order, count, start, count, try_claim, &ctx, &port);
			}
		}
		ctx.eim_filter = EIM_ANY;
	}
	assert(rc == PSNAT_FOUND);
	assert(ctx.probes_used <= count);

	if (!hit && !conflict) {
		uint16_t winner = eim_publish(eim, &ek, port, ct, now, force_update, port_bits, &anchored);

		if (winner != port) {
			ctx.eim_filter = EIM_ANY;
			ctx.probe_limit = 0;
			ctx.skip_port1 = 0;
			ctx.skip_port2 = 0;
			if (!try_claim(winner, &ctx)) {
				port = winner;
				hit = true;
			} else {
				conflict = true;
			}
		}
	}

	pthread_mutex_lock(&db->lock);
	assert(!db->taken[dst_idx][port]);
	db->taken[dst_idx][port] = true;
	atomic_store(&ct->confirmed, true);
	pthread_mutex_unlock(&db->lock);

	if (hit && !anchored)
		eim_publish(eim, &ek, port, ct, now, false, NULL, &anchored);

	*ct_out = ct;
	*was_hit = hit;
	return port;
}

static void test_pass1_pass2_migration_and_conflict(void)
{
	struct claim_table claims;
	struct eim_table eim;
	struct tuple_db db = { .lock = PTHREAD_MUTEX_INITIALIZER };
	unsigned short ports[2] = { 5000, 5002 }, order[2];
	uint8_t bits[PSNAT_BITMAP_BYTES] = { 0 };
	atomic_uint ticket = 0;
	struct mock_ct *c1, *c2, *c3, *c4, *c5, *c6;
	bool hit;

	claim_table_init(&claims, 1);
	eim_table_init(&eim, 2);
	assert(psnat_build_hybrid_order(order, 2, 16) == 2);
	psnat_port_set(bits, 5000);
	psnat_port_set(bits, 5002);

	/* Pass 1 gives client 1 and client 2 distinct EIM ports. */
	uint16_t p1 = simulate_flow(&claims, &eim, &db, ports, order, 2, bits, &ticket, 0x0a000002u, 30001, 0, 10, &c1, &hit);
	assert(!hit);
	uint16_t p2 = simulate_flow(&claims, &eim, &db, ports, order, 2, bits, &ticket, 0x0a000003u, 30002, 0, 10, &c2, &hit);
	assert(!hit && p2 != p1);

	/* Client 1 to another destination hits cached p1. */
	uint16_t p1b = simulate_flow(&claims, &eim, &db, ports, order, 2, bits, &ticket, 0x0a000002u, 30001, 1, 11, &c3, &hit);
	assert(hit && p1b == p1);

	/* Saturation: all ports owned by EIM; client 3 to dst 1 succeeds via Pass 2 sharing. */
	uint16_t p3 = simulate_flow(&claims, &eim, &db, ports, order, 2, bits, &ticket, 0x0a000004u, 30003, 1, 12, &c4, &hit);
	assert(!hit && p3 == p2);

	/* Conflict must not clobber existing key's sticky port when another client already recorded it. */
	struct eim_key k1 = make_eim_key(0x0a000002u, 30001);
	bool dummy_anc = false;
	assert(eim_publish(&eim, &k1, p2, c3, 13, false, bits, &dummy_anc) == p1);
	uint16_t chk = 0;
	assert(eim_lookup(&eim, &k1, 13, &chk) && chk == p1);

	assert_eim_invariants(&eim);

	/* Replay the losing publish after two initial misses. The winner
	 * installed p1 under a different policy; this caller only allows p2.
	 * It must keep its claim without replacing or anchoring the winner.
	 */
	memset(bits, 0, sizeof(bits));
	psnat_port_set(bits, p2);
	assert(eim_publish(&eim, &k1, p2, c3, 13, false, bits, &dummy_anc) == p2);
	assert(!dummy_anc && eim_lookup(&eim, &k1, 13, &chk) && chk == p1);

	/* An explicit migration after observing stale p1 can now replace it. */
	ports[0] = p2;
	order[0] = 0;
	uint16_t p1_mig = simulate_flow(&claims, &eim, &db, ports, order, 1, bits, &ticket, 0x0a000002u, 30001, 2, 14, &c5, &hit);
	assert(!hit && p1_mig == p2);
	uint16_t p1_mig2 = simulate_flow(&claims, &eim, &db, ports, order, 1, bits, &ticket, 0x0a000002u, 30001, 3, 15, &c6, &hit);
	assert(hit && p1_mig2 == p2);
	assert(atomic_load(&eim.port_use[p1]) == 0);

	ct_put(c1); ct_put(c2); ct_put(c3); ct_put(c4); ct_put(c5); ct_put(c6);
	claim_sweep(&claims, true);
	eim_table_destroy(&eim);
	claim_table_destroy(&claims);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: EIM Pass 1 preference, Pass 2 saturation sharing, conflict preservation, and migration");
}

static void test_unconfirmed_grace_and_confirmed_longevity(void)
{
	struct claim_table claims;
	struct eim_table eim;
	struct eim_key k = make_eim_key(0x0a000009u, 40001);
	struct claim_key ck = { .remote_ip = 0xc6336401u, .public_ip = 0xc0000201u, .remote_port = 9000, .public_port = 5000, .proto = 17 };

	claim_table_init(&claims, 3);
	eim_table_init(&eim, 4);

	/* Unconfirmed dropped packet: both claim and EIM hold a ref (refcount == 2 after skb drop). */
	struct mock_ct *ct_drop = ct_alloc();
	bool dummy_anc = false;
	assert(claim_acquire(&claims, &ck, ct_drop) == 0);
	eim_publish(&eim, &k, 5000, ct_drop, 100, false, NULL, &dummy_anc);
	ct_put(ct_drop); /* skb dropped before confirm -> refcount == 2 */
	assert(atomic_load(&live_ct_allocs) == 1);

	/* Before grace expires, neither table can reclaim ct_drop; after grace, EIM drops anchor -> claim reaps it. */
	eim_sweep(&eim, 101, false);
	claim_sweep(&claims, false);
	assert(atomic_load(&live_ct_allocs) == 1);
	eim_sweep(&eim, 100 + EIM_UNCONFIRMED_GRACE, false);
	claim_sweep(&claims, false);
	assert(atomic_load(&live_ct_allocs) == 0);

	/* A confirmed flow keeps its binding far past IDLE_TTL, and IDLE_TTL starts
	 * when the flow ends, not when it began (RFC 4787 REQ-5).
	 */
	struct mock_ct *ct_long = ct_alloc();
	atomic_store(&ct_long->confirmed, true);
	eim_publish(&eim, &k, 5000, ct_long, 200, false, NULL, &dummy_anc);
	eim_sweep(&eim, 200 + EIM_IDLE_TTL * 10, false);
	uint16_t got = 0;
	assert(eim_lookup(&eim, &k, 200 + EIM_IDLE_TTL * 10, &got) && got == 5000);
	atomic_store(&ct_long->dying, true);
	ct_put(ct_long);
	eim_sweep(&eim, 200 + EIM_IDLE_TTL * 11 - 1, false);
	assert(atomic_load(&live_ct_allocs) == 0);
	assert(eim_lookup(&eim, &k, 200 + EIM_IDLE_TTL * 11 - 1, &got) && got == 5000);
	eim_sweep(&eim, 200 + EIM_IDLE_TTL * 11, false);
	assert(atomic_load(&eim.active) == 0);

	eim_table_destroy(&eim);
	claim_table_destroy(&claims);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: unconfirmed 2s grace avoids claim-vs-EIM deadlock; confirmed anchor survives past idle TTL");
}

static struct mock_ct *confirmed_ct(bool assured, uint64_t expires_at)
{
	struct mock_ct *ct = ct_alloc();

	atomic_store(&ct->confirmed, true);
	atomic_store(&ct->assured, assured);
	ct->expires_at = expires_at;
	return ct;
}

static void ct_end(struct mock_ct *ct)
{
	atomic_store(&ct->dying, true);
	ct_put(ct);
}

/* RFC 4787 REQ-1: the binding stays as long as any of its flows does. */
static void test_binding_outlives_other_flows(void)
{
	struct eim_table eim;
	struct eim_key k = make_eim_key(0x0a00000au, 41641);
	struct mock_ct *cts[EIM_ANCHORS + 2];
	const int n = EIM_ANCHORS;
	uint64_t now = 1000;
	uint16_t got = 0;
	bool anc;

	eim_table_init(&eim, 5);

	/* A VPN client probes many servers at once and keeps talking to the first.
	 * No flow is assured yet, and the first one is the first to expire.
	 */
	for (int i = 0; i < 20; i++) {
		cts[i] = confirmed_ct(false, now + 60 + (uint64_t)i);
		eim_publish(&eim, &k, 5000, cts[i], now, false, NULL, &anc);
		assert(anc);
	}
	atomic_store(&cts[0]->assured, true);
	for (int i = 1; i < 20; i++)
		ct_end(cts[i]);
	now += EIM_IDLE_TTL * 3;
	eim_sweep(&eim, now, false);
	assert(eim_lookup(&eim, &k, now, &got) && got == 5000);
	ct_end(cts[0]);

	/* In a full slot, a new flow replaces the unassured one that expires first. */
	for (int i = 0; i < n; i++) {
		cts[i] = confirmed_ct(i != 7 && i != 9, now + (i == 7 ? 30 : 60));
		eim_publish(&eim, &k, 5000, cts[i], now, false, NULL, &anc);
		assert(anc);
	}
	cts[n] = confirmed_ct(true, now + 60);
	eim_publish(&eim, &k, 5000, cts[n], now, false, NULL, &anc);
	assert(anc && atomic_load(&cts[7]->refcount) == 1 && atomic_load(&cts[9]->refcount) == 2);

	/* Assured flows keep their place, so the flow that finds only those is not
	 * tracked. Any one of the tracked flows still holds the binding.
	 */
	atomic_store(&cts[9]->assured, true);
	cts[n + 1] = confirmed_ct(false, now + 60);
	eim_publish(&eim, &k, 5000, cts[n + 1], now, false, NULL, &anc);
	assert(!anc && atomic_load(&cts[n + 1]->refcount) == 1);
	for (int i = 0; i < n + 2; i++) {
		if (i != 20)
			ct_end(cts[i]);
	}
	now += EIM_IDLE_TTL * 3;
	eim_sweep(&eim, now, false);
	assert(eim_lookup(&eim, &k, now, &got) && got == 5000);

	ct_end(cts[20]);
	eim_sweep(&eim, now + EIM_IDLE_TTL, false);
	assert(atomic_load(&eim.active) == 0);

	eim_table_destroy(&eim);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: an EIM binding stays while any of its flows does, assured flows keep their anchor");
}

static void test_bucket_eviction(void)
{
	struct eim_table eim;
	struct eim_key keys[EIM_WAYS + 1];
	struct mock_ct *cts[EIM_WAYS + 1];
	uint32_t target_bucket = 0;
	uint16_t cand_port = 10000;
	int found = 0;

	eim_table_init(&eim, 0x55u);
	while (found < EIM_WAYS + 1) {
		struct eim_key k = make_eim_key(0x0a000010u, cand_port++);

		if (hash_bytes(&k, sizeof(k), eim.seed, EIM_BUCKETS - 1) == target_bucket)
			keys[found++] = k;
	}

	for (int i = 0; i < EIM_WAYS; i++) {
		cts[i] = ct_alloc();
		atomic_store(&cts[i]->confirmed, true);
		atomic_store(&cts[i]->assured, i != 1); /* slot 1 live unassured; slot 0,2,3 assured */
		bool anc = false;
		eim_publish(&eim, &keys[i], (uint16_t)(20000 + i), cts[i], (uint64_t)(100 + i * 10), false, NULL, &anc);
	}
	/* Mark slot 2 idle (dying anchor, not yet past IDLE_TTL); slots 0,1,3 still anchored. */
	atomic_store(&cts[2]->dying, true);
	ct_put(cts[2]);
	cts[2] = NULL;

	cts[EIM_WAYS] = ct_alloc();
	atomic_store(&cts[EIM_WAYS]->confirmed, true);
	atomic_store(&cts[EIM_WAYS]->assured, true);
	bool anc = false;
	eim_publish(&eim, &keys[EIM_WAYS], 20099, cts[EIM_WAYS], 150, false, NULL, &anc);

	/* Eviction must pick anchor-less idle slot 2 before unassured live slot 1 and assured slot 0. */
	uint16_t port = 0;
	assert(atomic_load(&eim.evictions) == 1);
	assert(atomic_load(&eim.active) == EIM_WAYS);
	assert(atomic_load(&eim.port_use[20002]) == 0);
	assert(!eim_lookup(&eim, &keys[2], 150, &port));
	assert(eim_lookup(&eim, &keys[0], 150, &port) && port == 20000);
	assert(eim_lookup(&eim, &keys[EIM_WAYS], 150, &port) && port == 20099);

	/* Next eviction with no idle slot must pick unassured slot 1 before assured slot 0. */
	struct mock_ct *ct_extra = ct_alloc();
	atomic_store(&ct_extra->confirmed, true);
	atomic_store(&ct_extra->assured, true);
	eim_publish(&eim, &keys[2], 20098, ct_extra, 160, false, NULL, &anc);
	assert(anc && atomic_load(&eim.evictions) == 2);
	assert(!eim_lookup(&eim, &keys[1], 160, &port));
	assert(eim_lookup(&eim, &keys[0], 160, &port) && port == 20000);

	/* All 4 slots are now live assured: a new key must NOT evict any of them. */
	struct eim_key extra_key = make_eim_key(0x0a000010u, cand_port);
	while (hash_bytes(&extra_key, sizeof(extra_key), eim.seed, EIM_BUCKETS - 1) != target_bucket)
		extra_key = make_eim_key(0x0a000010u, ++cand_port);
	struct mock_ct *ct_noevict = ct_alloc();
	atomic_store(&ct_noevict->confirmed, true);
	eim_publish(&eim, &extra_key, 20097, ct_noevict, 170, false, NULL, &anc);
	assert(!anc && atomic_load(&eim.evictions) == 2);
	assert(!eim_lookup(&eim, &extra_key, 170, &port));
	assert(eim_lookup(&eim, &keys[0], 170, &port) && port == 20000);

	ct_put(ct_extra);
	ct_put(ct_noevict);
	for (int i = 0; i < EIM_WAYS + 1; i++)
		ct_put(cts[i]);
	eim_table_destroy(&eim);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: bucket eviction prefers idle -> unassured and protects live assured mappings");
}

struct storm_arg {
	pthread_barrier_t *barrier;
	struct claim_table *claims;
	struct eim_table *eim;
	struct tuple_db *db;
	const unsigned short *ports;
	const unsigned short *order;
	const uint8_t *bits;
	atomic_uint *ticket;
	int tid;
	uint16_t mapped[4];
	struct mock_ct *cts[4];
};

static void *storm_worker(void *arg)
{
	struct storm_arg *w = arg;

	pthread_barrier_wait(w->barrier);
	for (uint8_t d = 0; d < 4; d++) {
		bool hit = false;

		w->mapped[d] = simulate_flow(w->claims, w->eim, w->db, w->ports,
					     w->order, 128, w->bits, w->ticket,
					     0x0a000100u + (uint32_t)w->tid,
					     (uint16_t)(41000 + w->tid), d,
					     500 + d, &w->cts[d], &hit);
		assert(d == 0 || (hit && w->mapped[d] == w->mapped[0]));
	}
	return NULL;
}

static void test_concurrent_eim_storm(void)
{
	struct claim_table claims;
	struct eim_table eim;
	struct tuple_db db = { .lock = PTHREAD_MUTEX_INITIALIZER };
	unsigned short ports[128], order[128];
	uint8_t bits[PSNAT_BITMAP_BYTES] = { 0 };
	struct storm_arg args[WORKERS] = { 0 };
	pthread_t threads[WORKERS];
	pthread_barrier_t barrier;
	atomic_uint ticket = 0;

	claim_table_init(&claims, 0x1111u);
	eim_table_init(&eim, 0x2222u);
	assert(psnat_build_hybrid_order(order, 128, 16) == 128);
	for (unsigned int i = 0; i < 128; i++) {
		ports[i] = (unsigned short)(21000 + i);
		psnat_port_set(bits, ports[i]);
	}

	assert(pthread_barrier_init(&barrier, NULL, WORKERS) == 0);
	for (int i = 0; i < WORKERS; i++) {
		args[i].barrier = &barrier;
		args[i].claims = &claims;
		args[i].eim = &eim;
		args[i].db = &db;
		args[i].ports = ports;
		args[i].order = order;
		args[i].bits = bits;
		args[i].ticket = &ticket;
		args[i].tid = i;
		assert(pthread_create(&threads[i], NULL, storm_worker, &args[i]) == 0);
	}
	for (int i = 0; i < WORKERS; i++)
		assert(pthread_join(threads[i], NULL) == 0);
	assert(pthread_barrier_destroy(&barrier) == 0);

	bool seen[65536] = { 0 };
	for (int i = 0; i < WORKERS; i++) {
		assert(!seen[args[i].mapped[0]]);
		seen[args[i].mapped[0]] = true;
		for (int d = 0; d < 4; d++) {
			atomic_store(&args[i].cts[d]->dying, true);
			ct_put(args[i].cts[d]);
		}
	}
	claim_sweep(&claims, false);
	eim_sweep(&eim, 503 + EIM_IDLE_TTL, false);
	assert(atomic_load(&claims.active) == 0);
	assert(atomic_load(&eim.active) == 0);
	eim_table_destroy(&eim);
	claim_table_destroy(&claims);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: 16-thread EIM storm preserves per-endpoint ports with zero leaks");
}

struct race_same_key_arg {
	pthread_barrier_t *barrier;
	struct claim_table *claims;
	struct eim_table *eim;
	struct tuple_db *db;
	const unsigned short *ports;
	const unsigned short *order;
	const uint8_t *bits;
	atomic_uint *ticket;
	uint8_t dst_idx;
	uint16_t port;
	struct mock_ct *ct;
};

static void *same_key_worker(void *arg)
{
	struct race_same_key_arg *a = arg;
	bool hit = false;

	pthread_barrier_wait(a->barrier);
	a->port = simulate_flow(a->claims, a->eim, a->db, a->ports, a->order, 64,
				a->bits, a->ticket, 0x0a000201u, 45000, a->dst_idx,
				600, &a->ct, &hit);
	return NULL;
}

static void test_concurrent_same_key_race(void)
{
	struct claim_table claims;
	struct eim_table eim;
	struct tuple_db db = { .lock = PTHREAD_MUTEX_INITIALIZER };
	unsigned short ports[64], order[64];
	uint8_t bits[PSNAT_BITMAP_BYTES] = { 0 };
	struct race_same_key_arg args[2] = { 0 };
	pthread_t threads[2];
	pthread_barrier_t barrier;
	atomic_uint ticket = 0;

	claim_table_init(&claims, 0x3333u);
	eim_table_init(&eim, 0x4444u);
	assert(psnat_build_hybrid_order(order, 64, 16) == 64);
	for (unsigned int i = 0; i < 64; i++) {
		ports[i] = (unsigned short)(22000 + i);
		psnat_port_set(bits, ports[i]);
	}

	assert(pthread_barrier_init(&barrier, NULL, 2) == 0);
	for (int i = 0; i < 2; i++) {
		args[i].barrier = &barrier;
		args[i].claims = &claims;
		args[i].eim = &eim;
		args[i].db = &db;
		args[i].ports = ports;
		args[i].order = order;
		args[i].bits = bits;
		args[i].ticket = &ticket;
		args[i].dst_idx = (uint8_t)i;
		assert(pthread_create(&threads[i], NULL, same_key_worker, &args[i]) == 0);
	}
	for (int i = 0; i < 2; i++)
		assert(pthread_join(threads[i], NULL) == 0);
	assert(pthread_barrier_destroy(&barrier) == 0);

	assert(args[0].port == args[1].port);
	assert(atomic_load(&eim.active) == 1);
	for (int i = 0; i < 2; i++) {
		atomic_store(&args[i].ct->dying, true);
		ct_put(args[i].ct);
	}
	claim_sweep(&claims, false);
	eim_sweep(&eim, 600 + EIM_IDLE_TTL, false);
	eim_table_destroy(&eim);
	claim_table_destroy(&claims);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: concurrent first-flow race on one key converges on one public port");
}

static void test_eim_budget_cap(void)
{
	struct claim_table claims;
	struct eim_table eim;
	struct tuple_db db = { .lock = PTHREAD_MUTEX_INITIALIZER };
	unsigned short ports[65], order[65], port = 0;
	uint8_t bits[PSNAT_BITMAP_BYTES] = { 0 };
	struct mock_ct *ct = ct_alloc();
	enum psnat_result rc;

	claim_table_init(&claims, 0x5555u);
	eim_table_init(&eim, 0x6666u);
	assert(psnat_build_hybrid_order(order, 65, 16) == 65);
	for (unsigned int i = 0; i < 65; i++) {
		ports[i] = (unsigned short)(23000 + i);
		psnat_port_set(bits, ports[i]);
		db.taken[0][ports[i]] = true;
		if (i < 30)
			atomic_store(&eim.port_use[ports[i]], 1);
	}

	/* Mixed EIM-free and EIM-used busy pool: Pass 1 + Pass 2 must share
	 * the explicit budget of 64 without duplicate probes.
	 */
	struct cand_ctx ctx = {
		.claims = &claims,
		.eim = &eim,
		.db = &db,
		.ct = ct,
		.dst_idx = 0,
		.eim_filter = EIM_FREE_ONLY,
		.probe_limit = 64,
	};
	rc = psnat_select_order(ports, order, 65, 0, 64, try_claim, &ctx, &port);
	assert(rc == PSNAT_BUDGET && ctx.eim_skipped > 0);
	ctx.eim_filter = EIM_USED_ONLY;
	rc = psnat_select_order(ports, order, 65, 0, 64, try_claim, &ctx, &port);
	assert(rc == PSNAT_BUDGET && ctx.probes_used == 64);

	/* Cached conflict consumes 1 probe from budget 1; remaining ports are not tried. */
	unsigned short order2[2];
	assert(psnat_build_hybrid_order(order2, 2, 16) == 2);
	db.taken[0][ports[1]] = false;
	memset(&ctx, 0, sizeof(ctx));
	ctx.claims = &claims;
	ctx.eim = &eim;
	ctx.db = &db;
	ctx.ct = ct;
	ctx.dst_idx = 0;
	ctx.probe_limit = 1;
	assert(try_claim(ports[0], &ctx) == 1);
	ctx.skip_port1 = ports[0];
	ctx.eim_filter = EIM_FREE_ONLY;
	rc = psnat_select_order(ports, order2, 2, 0, 1, try_claim, &ctx, &port);
	if (rc != PSNAT_FOUND && ctx.eim_skipped && ctx.probes_used >= ctx.probe_limit)
		ctx.budget_capped = true;
	if (rc != PSNAT_FOUND && ctx.budget_capped)
		rc = PSNAT_BUDGET;
	assert(rc == PSNAT_BUDGET && ctx.probes_used == 1);

	/* With budget 2 on a 2-port pool, skip_port1 lets the 2nd probe find ports[1]. */
	memset(&ctx, 0, sizeof(ctx));
	ctx.claims = &claims;
	ctx.eim = &eim;
	ctx.db = &db;
	ctx.ct = ct;
	ctx.dst_idx = 0;
	ctx.probe_limit = 2;
	assert(try_claim(ports[0], &ctx) == 1);
	ctx.skip_port1 = ports[0];
	ctx.eim_filter = EIM_FREE_ONLY;
	rc = psnat_select_order(ports, order2, 2, 0, 2, try_claim, &ctx, &port);
	if (rc != PSNAT_FOUND && ctx.eim_skipped) {
		ctx.eim_filter = EIM_USED_ONLY;
		rc = psnat_select_order(ports, order2, 2, 0, 2, try_claim, &ctx, &port);
	}
	assert(rc == PSNAT_FOUND && port == ports[1] && ctx.probes_used == 2);

	for (unsigned int i = 0; i < 30; i++)
		atomic_store(&eim.port_use[ports[i]], 0);
	ct_put(ct);
	claim_sweep(&claims, true);
	eim_table_destroy(&eim);
	claim_table_destroy(&claims);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: EIM Pass 1 + Pass 2 share explicit budget without exceeding or duplicating probes");
}

int main(void)
{
	test_pass1_pass2_migration_and_conflict();
	test_unconfirmed_grace_and_confirmed_longevity();
	test_binding_outlives_other_flows();
	test_bucket_eviction();
	test_concurrent_eim_storm();
	test_concurrent_same_key_race();
	test_eim_budget_cap();
	return 0;
}
