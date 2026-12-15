// SPDX-License-Identifier: GPL-2.0-only
/* Deterministic coverage, not packet throughput. Each lookup sees the same
 * snapshot. Sweep all start indices once for each budget and occupancy. */
#include <stdio.h>
#include "selector.h"

enum { N = 1004 };

struct snapshot {
	unsigned char used[N + 1];
	unsigned int probes;
};

static int busy(unsigned short port, void *ctx)
{
	struct snapshot *s = ctx;

	s->probes++;
	return s->used[port];
}

int main(void)
{
	/* Port values are labels: the selector walks indices, not port numbers. */
	unsigned short ports[N];
	const unsigned int budgets[] = { 1, 8, 32, 128, N };
	const unsigned int loads[] = { 502, 904, 994, 1003 };

	for (unsigned int i = 0; i < N; i++)
		ports[i] = i + 1;

	puts("layout,occupied,budget,misses,mean_probes");
	for (unsigned int layout = 0; layout < 2; layout++) {
		for (unsigned int l = 0; l < sizeof(loads) / sizeof(*loads); l++) {
			struct snapshot s = { 0 };
			for (unsigned int i = 0; i < N; i++)
				s.used[ports[i]] = layout ?
					(i + 1) * loads[l] / N != i * loads[l] / N :
					i < loads[l];
			for (unsigned int b = 0; b < sizeof(budgets) / sizeof(*budgets); b++) {
				unsigned int misses = 0;
				s.probes = 0;
				for (unsigned int i = 0; i < N; i++) {
					unsigned short port;
					enum mape_result rc = mape_select(ports, N, i,
						budgets[b], busy, &s, &port);
					if (rc == MAPE_BUDGET)
						misses++;
					else if (rc != MAPE_FOUND || s.used[port])
						return 1;
				}
				printf("%s,%u,%u,%u,%.2f\n", layout ? "spread" : "cluster",
				       loads[l], budgets[b], misses, (double)s.probes / N);
			}
		}
	}
	return 0;
}
