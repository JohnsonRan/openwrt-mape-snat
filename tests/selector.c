// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "selector.h"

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
				enum mape_result rc = mape_select(ports, n, start, 1,
					budget, busy, &f, &selected);

				assert(f.probes <= budget && f.probes <= n);
				if (skip < n && skip < budget) {
					assert(rc == MAPE_FOUND);
					assert(selected == ports[(start + skip) % n]);
					assert(f.probes == skip + 1);
				} else {
					assert(rc == (budget < n ? MAPE_BUDGET : MAPE_EXHAUSTED));
					assert(selected == 0);
				}
			}
		}
	}
	assert(mape_select(ports, n, n, 1, 1, busy, &f, &selected) == MAPE_INVALID);
	assert(mape_select(ports, 0, 0, 1, 1, busy, &f, &selected) == MAPE_INVALID);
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
	assert(mape_select(ports, n, 0, 1, 32, busy, &f, &port) == MAPE_FOUND);
	assert(mape_select(ports, n, 0, 1, 32, busy, &f, &other) == MAPE_FOUND);
	assert(port == 1250 && other == port);
	f.used[port] = 1;
	assert(mape_select(ports, n, 0, 1, 32, busy, &f, &other) == MAPE_FOUND);
	assert(other == 1252);
	puts("PASS: visible collision skips to 1252; simultaneous lookups can still tie");

	for (unsigned int i = 0; i < n; i++)
		f.used[ports[i]] = 1;
	f.used[ports[32]] = 0;
	f.probes = 0;
	assert(mape_select(ports, n, 0, 1, 32, busy, &f, &port) == MAPE_BUDGET);
	assert(f.probes == 32);
	assert(mape_select(ports, n, 0, 1, n, busy, &f, &port) == MAPE_FOUND);
	assert(port == ports[32]);
	puts("PASS: 32-probe limit can miss the only free port (index 32)");

	memset(&f, 0, sizeof(f));
	for (unsigned int i = 0; i < n; i++) {
		assert(mape_select(ports, n, 0, 1, n, busy, &f, &port) == MAPE_FOUND);
		assert(port == ports[i] && !f.used[port]);
		f.used[port] = 1;
	}
	assert(mape_select(ports, n, 0, 1, n, busy, &f, &port) == MAPE_EXHAUSTED);
	printf("PASS: serial full scan, %u legal ports; %u probes including exhaustion\n",
	       n, f.probes);
}

static void dispersed(void)
{
	static unsigned short ports[65535];
	struct fixture f = { 0 };
	unsigned short port;

	assert(!mape_stride(0) && !mape_stride(65536));
	for (unsigned int n = 1; n <= 65535; n++) {
		unsigned int step = mape_stride(n), a = n, b = step;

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
		unsigned int step = mape_stride(n);
		unsigned int last = (n - 1 + n - step) % n;

		f.used[ports[last]] = 0;
		f.probes = 0;
		assert(mape_select(ports, n, n - 1, step, n - 1, busy, &f, &port)
		       == MAPE_BUDGET);
		assert(f.probes == n - 1);
		assert(mape_select(ports, n, n - 1, step, n, busy, &f, &port)
		       == MAPE_FOUND);
		assert(port == ports[last]);
		f.used[port] = 1;
	}
	puts("PASS: coprime strides for 1..65535, final candidate and wrap");
}

int main(void)
{
	dispersed();
	small_sets();
	map_fixture();
	return 0;
}
