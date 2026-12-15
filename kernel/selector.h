/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MAPE_SELECTOR_H
#define MAPE_SELECTOR_H

enum mape_result {
	MAPE_FOUND,
	MAPE_EXHAUSTED,
	MAPE_BUDGET,
	MAPE_INVALID,
};

static inline unsigned int mape_coprime_below(unsigned int count, unsigned int step)
{
	for (; step > 1; step--) {
		unsigned int a = count, b = step;

		while (b) {
			unsigned int rem = a % b;

			a = b;
			b = rem;
		}
		if (a == 1)
			break;
	}
	return step;
}

/* Compute at policy creation. The fixed-point golden-ratio approximation
 * fits in 32 bits, and the coprime adjustment ensures a full cycle.
 */
static inline unsigned int mape_stride(unsigned int count)
{
	if (!count || count > 65535)
		return 0;
	return mape_coprime_below(count, (count * 40503u + 32768u) >> 16);
}

/* Caller supplies immutable, unique, allowed host-order ports, excluding
 * reservations, and a prevalidated step coprime to count. An availability
 * check alone does NOT reserve a tuple. Wrap the index, never the port.
 */
static inline enum mape_result
mape_select(const unsigned short *ports, unsigned int count,
	    unsigned int start, unsigned int step, unsigned int budget,
	    int (*busy)(unsigned short, void *), void *ctx,
	    unsigned short *selected)
{
	unsigned int i;

	if (!ports || !count || count > 65535 || start >= count ||
	    !step || step > count || !busy || !selected)
		return MAPE_INVALID;

	for (i = 0; i < count && i < budget; i++) {
		unsigned short port = ports[start];

		if (!port)
			return MAPE_INVALID;
		if (!busy(port, ctx)) {
			*selected = port;
			return MAPE_FOUND;
		}
		start += step;
		if (start >= count)
			start -= count;
	}

	return i == count ? MAPE_EXHAUSTED : MAPE_BUDGET;
}

#endif
