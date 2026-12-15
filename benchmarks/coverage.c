// SPDX-License-Identifier: GPL-2.0-only
/* Fixed snapshots, not packet throughput. Compare identical starts, including
 * the counterexample where occupancy follows the dispersed order itself. */
#include <stdio.h>
#include <stdlib.h>
#include "selector.h"

enum { N = 1004, LINEAR = 0, DISPERSED = 1, HYBRID = 2, MIXED = 3, CHOICES = 16 };
enum { ORDERS = MIXED + CHOICES };
static unsigned short order[ORDERS][N];

/* Policy-time permutations of relative indices, not port numbers. The hybrid
 * alternates the first 16 nearby slots with far slots, then continues the
 * dispersed walk, skipping offsets already covered by the nearby slots. */
static void prepare(void)
{
	unsigned int step = mape_stride(N), n = 0, near = 0;

	for (unsigned int i = 0; i < N; i++) {
		unsigned int offset = i * step % N;

		order[LINEAR][i] = i;
		order[DISPERSED][i] = offset;
		if (offset < 16)
			continue;
		if (near < 16)
			order[HYBRID][n++] = near++;
		order[HYBRID][n++] = offset;
	}
	for (unsigned int j = 0; j < CHOICES; j++) {
		step = mape_coprime_below(N, (2 * j + 1) * N / (2 * CHOICES));
		for (unsigned int i = 0; i < N; i++)
			order[MIXED + j][i] = i * step % N;
	}
	for (unsigned int j = 0; j < ORDERS; j++) {
		unsigned char seen[N] = { 0 };
		for (unsigned int i = 0; i < N; i++) {
			unsigned int offset = order[j][i];
			if (offset >= N || seen[offset]++)
				abort();
		}
	}
}

static void measure(const unsigned char *used, const char *layout,
		    unsigned int occupied, unsigned int method, unsigned int budget)
{
	static const char *names[] = { "linear", "dispersed", "hybrid", "mixed" };
	unsigned int misses = 0, probes = 0;

	for (unsigned int start = 0; start < N; start++) {
		unsigned int j = method == MIXED ? MIXED + start % CHOICES : method;
		unsigned int k;

		for (k = 0; k < budget; k++) {
			probes++;
			if (!used[(start + order[j][k]) % N])
				break;
		}
		misses += k == budget;
	}
	if (budget == N && misses)
		abort();
	printf("%s,%u,%s,%u,%u,%.2f\n", layout, occupied, names[method],
	       budget, misses, (double)probes / N);
}

int main(void)
{
	const unsigned int budgets[] = { 1, 8, 32, 128, N };
	const unsigned int loads[] = { 502, 904, 994, 1003 };
	const char *layouts[] = { "cluster", "spread", "stride-cluster" };

	prepare();
	puts("layout,occupied,method,budget,misses,mean_probes");
	for (unsigned int layout = 0; layout < 3; layout++) {
		for (unsigned int l = 0; l < sizeof(loads) / sizeof(*loads); l++) {
			unsigned char used[N] = { 0 };
			for (unsigned int i = 0; i < N; i++) {
				unsigned int slot = layout == 2 ? order[DISPERSED][i] : i;
				used[slot] = layout == 1 ?
					(i + 1) * loads[l] / N != i * loads[l] / N :
					i < loads[l];
			}
			for (unsigned int b = 0; b < sizeof(budgets) / sizeof(*budgets); b++)
				for (unsigned int j = LINEAR; j <= MIXED; j++)
					measure(used, layouts[layout], loads[l], j, budgets[b]);
		}
	}
	return 0;
}
