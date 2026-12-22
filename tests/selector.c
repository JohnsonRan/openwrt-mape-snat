// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "selector.h"
#include "psnat_uapi.h"

struct fixture {
	unsigned char used[65536];
	unsigned int probes;
};

static int busy(unsigned short port, void *data)
{
	struct fixture *f = data;

	f->probes++;
	return f->used[port];
}

static void small_sets(void)
{
	/* Every occupancy mask, starting slot and probe budget for a small
	 * sparse set, including wraparound and 65535. */
	const unsigned short ports[] = { 1250, 1252, 1254, 1255, 65535 };
	const unsigned int n = sizeof(ports) / sizeof(ports[0]);
	struct fixture f = { 0 };
	unsigned short selected;

	for (unsigned int mask = 0; mask < (1u << n); mask++) {
		for (unsigned int i = 0; i < n; i++)
			f.used[ports[i]] = (mask >> i) & 1;
		for (unsigned int start = 0; start < n; start++) {
			unsigned int skip = 0;
			while (skip < n && f.used[ports[(start + skip) % n]])
				skip++;
			for (unsigned int budget = 0; budget <= n + 1; budget++) {
				f.probes = 0;
				selected = 0;
				enum psnat_result rc = psnat_select(ports, n, start, 1,
					budget, busy, &f, &selected);

				assert(f.probes <= budget && f.probes <= n);
				if (skip < n && skip < budget) {
					assert(rc == PSNAT_FOUND);
					assert(selected == ports[(start + skip) % n]);
					assert(f.probes == skip + 1);
				} else {
					assert(rc == (budget < n ? PSNAT_BUDGET : PSNAT_EXHAUSTED));
					assert(selected == 0);
				}
			}
		}
	}
	assert(psnat_select(ports, n, n, 1, 1, busy, &f, &selected) == PSNAT_INVALID);
	assert(psnat_select(ports, 0, 0, 1, 1, busy, &f, &selected) == PSNAT_INVALID);
	puts("PASS: exhaustive sparse-set masks, wrap, budget and exhaustion");
}

static void map_fixture(void)
{
	/* Same profile as luci-app-jp-ipoe/tests/snat-collision.py:
	 * 63 blocks of 16, minus four reservations in the first block. */
	unsigned short ports[1008], port, other;
	unsigned int n = 0;
	struct fixture f = { 0 };

	for (unsigned int p = 1248; p < 65536; p += 1024)
		for (unsigned int i = p; i < p + 16; i++)
			if (i != 1248 && i != 1249 && i != 1251 && i != 1253)
				ports[n++] = i;
	assert(n == 1004);

	/* Two lookups before either confirmation see the same free tuple. */
	assert(psnat_select(ports, n, 0, 1, 32, busy, &f, &port) == PSNAT_FOUND);
	assert(psnat_select(ports, n, 0, 1, 32, busy, &f, &other) == PSNAT_FOUND);
	assert(port == 1250 && other == port);
	f.used[port] = 1;
	assert(psnat_select(ports, n, 0, 1, 32, busy, &f, &other) == PSNAT_FOUND);
	assert(other == 1252);
	puts("PASS: visible collision skips to 1252; simultaneous lookups can still tie");

	for (unsigned int i = 0; i < n; i++)
		f.used[ports[i]] = 1;
	f.used[ports[32]] = 0;
	f.probes = 0;
	assert(psnat_select(ports, n, 0, 1, 32, busy, &f, &port) == PSNAT_BUDGET);
	assert(f.probes == 32);
	assert(psnat_select(ports, n, 0, 1, n, busy, &f, &port) == PSNAT_FOUND);
	assert(port == ports[32]);
	puts("PASS: 32-probe limit can miss the only free port (index 32)");

	memset(&f, 0, sizeof(f));
	for (unsigned int i = 0; i < n; i++) {
		assert(psnat_select(ports, n, 0, 1, n, busy, &f, &port) == PSNAT_FOUND);
		assert(port == ports[i] && !f.used[port]);
		f.used[port] = 1;
	}
	assert(psnat_select(ports, n, 0, 1, n, busy, &f, &port) == PSNAT_EXHAUSTED);
	printf("PASS: serial full scan, %u legal ports; %u probes including exhaustion\n",
	       n, f.probes);
}

static void dispersed(void)
{
	static unsigned short ports[65535];
	struct fixture f = { 0 };
	unsigned short port;

	assert(!psnat_stride(0) && !psnat_stride(65536));
	for (unsigned int n = 1; n <= 65535; n++) {
		unsigned int step = psnat_stride(n), a = n, b = step;

		assert(step && step <= n);
		while (b) {
			unsigned int rem = a % b;
			a = b;
			b = rem;
		}
		assert(a == 1);
		ports[n - 1] = n;
		f.used[n] = 1;
	}
	for (unsigned int n = 1; n <= 65535; n = n < 1004 ? 1004 : n * 2 + 1) {
		unsigned int step = psnat_stride(n);
		unsigned int last = (n - 1 + n - step) % n;

		f.used[ports[last]] = 0;
		f.probes = 0;
		assert(psnat_select(ports, n, n - 1, step, n - 1, busy, &f, &port)
		       == PSNAT_BUDGET);
		assert(f.probes == n - 1);
		assert(psnat_select(ports, n, n - 1, step, n, busy, &f, &port)
		       == PSNAT_FOUND);
		assert(port == ports[last]);
		f.used[port] = 1;
	}
	puts("PASS: coprime strides for 1..65535, final candidate and wrap");
}

static void hybrid_order_tests(void)
{
	static unsigned short ports[1004], order[65535], bad_order[8];
	static unsigned char seen[65535];
	struct fixture f = { 0 };
	const unsigned int sizes[] = {
		1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 32, 33, 64, 1004, 4096, 65535
	};
	unsigned int misses = 0;
	unsigned short port;

	assert(psnat_build_hybrid_order(NULL, 10, 16) == 0);
	assert(psnat_build_hybrid_order(order, 0, 16) == 0);
	assert(psnat_build_hybrid_order(order, 65536, 16) == 0);

	for (unsigned int s = 0; s < sizeof(sizes) / sizeof(*sizes); s++) {
		unsigned int n = sizes[s];

		assert(psnat_build_hybrid_order(order, n, 16) == n);
		memset(seen, 0, n);
		for (unsigned int i = 0; i < n; i++) {
			assert(order[i] < n);
			assert(!seen[order[i]]++);
		}
	}

	assert(psnat_build_hybrid_order(order, 1004, 16) == 1004);
	for (unsigned int i = 0; i < 1004; i++)
		ports[i] = (unsigned short)(i + 1000);

	/* Contiguous cluster (first 904 slots occupied): linear misses 873/1004
	 * at budget 32, hybrid misses 0. */
	for (unsigned int i = 0; i < 904; i++)
		f.used[ports[i]] = 1;
	for (unsigned int start = 0; start < 1004; start++)
		misses += psnat_select_order(ports, order, 1004, start, 32,
					    busy, &f, &port) != PSNAT_FOUND;
	assert(misses == 0);

	/* Stride-619 cluster: dispersed misses 873/1004 at budget 32, hybrid 0. */
	memset(&f, 0, sizeof(f));
	for (unsigned int i = 0; i < 904; i++)
		f.used[ports[(i * psnat_stride(1004)) % 1004]] = 1;
	for (unsigned int start = 0; start < 1004; start++)
		misses += psnat_select_order(ports, order, 1004, start, 32,
					    busy, &f, &port) != PSNAT_FOUND;
	assert(misses == 0);

	/* Budget / exhaustion / invalid input boundaries on psnat_select_order. */
	for (unsigned int i = 0; i < 1004; i++)
		f.used[ports[i]] = 1;
	/* The slow path resumes at probe 65, never re-checking the prefix. */
	f.used[ports[1003]] = 0;
	unsigned int extended = 0;
	for (unsigned int start = 0; start < 1004; start++) {
		f.probes = 0;
		enum psnat_result rc = psnat_select_order(ports, order, 1004, start,
							PSNAT_FAST_PROBES, busy, &f, &port);
		if (rc == PSNAT_BUDGET) {
			assert(f.probes == PSNAT_FAST_PROBES);
			extended++;
			rc = psnat_select_order_from(ports, order, 1004, start,
						    PSNAT_FAST_PROBES, PSNAT_DEFAULT_BUDGET,
						    busy, &f, &port);
		}
		assert(rc == PSNAT_FOUND && port == ports[1003] && f.probes <= 1004);
	}
	assert(extended == 1004 - PSNAT_FAST_PROBES);
	f.used[ports[1003]] = 1;
	puts("PASS: 1004 starts with one free port, 940 rescued by bounded continuation");
	assert(psnat_select_order(ports, order, 1004, 0, 32, busy, &f, &port) == PSNAT_BUDGET);
	assert(psnat_select_order(ports, order, 1004, 0, 1004, busy, &f, &port) == PSNAT_EXHAUSTED);
	f.used[ports[order[1003]]] = 0;
	assert(psnat_select_order(ports, order, 1004, 0, 1004, busy, &f, &port) == PSNAT_FOUND);
	assert(port == ports[order[1003]]);

	assert(psnat_build_hybrid_order(bad_order, 8, 16) == 8);
	bad_order[0] = 8;
	assert(psnat_select_order(ports, bad_order, 8, 0, 8, busy, &f, &port) == PSNAT_INVALID);
	ports[0] = 0;
	assert(psnat_select_order(ports, order, 8, 0, 8, busy, &f, &port) == PSNAT_INVALID);
	assert(psnat_select_order(NULL, order, 8, 0, 8, busy, &f, &port) == PSNAT_INVALID);
	assert(psnat_select_order(ports, NULL, 8, 0, 8, busy, &f, &port) == PSNAT_INVALID);
	puts("PASS: hybrid permutation builder and order-based selection");
}

int main(void)
{
	dispersed();
	small_sets();
	map_fixture();
	hybrid_order_tests();
	return 0;
}
