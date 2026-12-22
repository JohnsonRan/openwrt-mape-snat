// SPDX-License-Identifier: GPL-2.0-only
/* A forced window before confirmation. Each array represents ONE remote
 * endpoint and one public IP, namespace, zone and protocol. User space only.
 * No worker releases its pending claim before the batch has joined. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include "selector.h"

enum { N = 1004, WORKERS = 16, BUDGET = 32 };
/* RANDOM_CLAIM is what the module does: an unpredictable start, with the
 * pending claim (not distinct starts) keeping concurrent flows apart. */
enum mode { SAME_START, TICKET, CLAIM, RANDOM_CLAIM };
struct batch {
	pthread_barrier_t start;
	atomic_uint ticket;
	atomic_bool pending[N + 1];
	unsigned short ports[N];
	enum mode mode;
	unsigned int occupied;
	unsigned char used[N + 1];
};

struct worker {
	struct batch *batch;
	unsigned int seed;
	unsigned short selected;
	enum psnat_result result;
};

static int unavailable(unsigned short port, void *ctx)
{
	struct batch *b = ctx;

	if (b->used[port])
		return 1;
	return (b->mode == CLAIM || b->mode == RANDOM_CLAIM) &&
	       atomic_exchange(&b->pending[port], 1);
}

static void *run(void *ctx)
{
	struct worker *w = ctx;
	struct batch *b = w->batch;
	unsigned int start = b->occupied == N - 1 ? N - 1 : 0;

	pthread_barrier_wait(&b->start);
	if (b->mode == RANDOM_CLAIM)
		start = (unsigned int)rand_r(&w->seed) % N;
	else if (b->mode != SAME_START)
		start = (start + atomic_fetch_add(&b->ticket, 1)) % N;
	w->result = psnat_select(b->ports, N, start, psnat_stride(N), BUDGET,
				unavailable, b, &w->selected);
	return NULL;
}

static void experiment(enum mode mode, unsigned int occupied)
{
	struct batch b = { .mode = mode, .occupied = occupied };
	struct worker workers[WORKERS] = { 0 };
	pthread_t threads[WORKERS];
	unsigned int seen[N + 1] = { 0 }, unique = 0, ties = 0, misses = 0;

	assert(!pthread_barrier_init(&b.start, NULL, WORKERS));
	for (unsigned int i = 0; i < N; i++)
		b.ports[i] = i + 1;
	/* 13 * 619 mod 1004 == 15: workers 0 and 15 converge on slot 15
	 * despite distinct tickets when the first 13 stride slots are busy. */
	for (unsigned int i = 0; i < occupied; i++) {
		unsigned int slot = occupied == 13 ? i * psnat_stride(N) % N : i;
		b.used[b.ports[slot]] = 1;
	}
	for (unsigned int i = 0; i < WORKERS; i++) {
		workers[i].batch = &b;
		workers[i].seed = 0x9e3779b9u * (i + 1) + occupied;
		assert(!pthread_create(&threads[i], NULL, run, &workers[i]));
	}
	for (unsigned int i = 0; i < WORKERS; i++) {
		assert(!pthread_join(threads[i], NULL));
		unsigned int p = workers[i].selected;
		if (workers[i].result == PSNAT_BUDGET) {
			misses++;
			continue;
		}
		assert(workers[i].result == PSNAT_FOUND && p && p <= N && !b.used[p]);
		if (seen[p]++)
			ties++;
		else
			unique++;
	}
	assert(!pthread_barrier_destroy(&b.start));
	if (mode == CLAIM || mode == RANDOM_CLAIM)
		assert(!ties);
	if (!occupied)
		assert(unique == (mode == SAME_START ? 1 : WORKERS));
	if (occupied == 13 && mode == TICKET)
		assert(ties == 1);
	if (occupied == 13 && (mode == CLAIM || mode == RANDOM_CLAIM))
		assert(unique == WORKERS);
	/* Random starts mostly miss the one free slot within the budget. */
	if (occupied == N - 1)
		assert(mode == RANDOM_CLAIM ? unique <= 1 : unique == 1);
	printf("%u,%s,%u,%u,%u\n", occupied,
	       mode == SAME_START ? "same" : mode == TICKET ? "ticket" :
	       mode == CLAIM ? "claim" : "random+claim",
	       unique, ties, misses);
}

int main(void)
{
	puts("occupied,mode,unique,ties,budget_misses");
	for (enum mode mode = SAME_START; mode <= RANDOM_CLAIM; mode++) {
		experiment(mode, 0);
		experiment(mode, 13);
		experiment(mode, 904);
		experiment(mode, N - 1);
	}
	return 0;
}
