/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef PSNAT_SELECTOR_H
#define PSNAT_SELECTOR_H

enum psnat_result {
	PSNAT_FOUND,
	PSNAT_EXHAUSTED,
	PSNAT_BUDGET,
	PSNAT_INVALID,
};

static inline unsigned int psnat_coprime_below(unsigned int count, unsigned int step)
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
static inline unsigned int psnat_stride(unsigned int count)
{
	if (!count || count > 65535)
		return 0;
	return psnat_coprime_below(count, (count * 40503u + 32768u) >> 16);
}

/* Policy-time hybrid order: alternates up to near_count nearby slots with far
 * dispersed slots, then emits remaining far slots (or remaining near slots when
 * count <= 2 * near_count). Output is always a permutation of 0..count-1.
 */
static inline unsigned int
psnat_build_hybrid_order(unsigned short *order, unsigned int count,
			unsigned int near_count)
{
	unsigned int step, near_limit, i, n = 0, near = 0;

	if (!order || !count || count > 65535)
		return 0;

	step = psnat_stride(count);
	if (!step)
		return 0;

	near_limit = near_count < count ? near_count : count;

	for (i = 0; i < count; i++) {
		/* Both factors fit in 16 bits. Avoid 64-bit division on 32-bit targets. */
		unsigned int offset = (i * step) % count;

		if (offset < near_limit)
			continue;
		if (near < near_limit)
			order[n++] = (unsigned short)(near++);
		order[n++] = (unsigned short)offset;
	}
	while (near < near_limit)
		order[n++] = (unsigned short)(near++);

	return n == count ? n : 0;
}

/* Caller supplies immutable, unique, allowed host-order ports, excluding
 * reservations, and a precomputed permutation order of 0..count-1. An
 * availability check alone does NOT reserve a tuple. For continuation,
 * first is the prefix already visited and budget is the total limit.
 */
static inline enum psnat_result
psnat_select_order_from(const unsigned short *ports, const unsigned short *order,
		       unsigned int count, unsigned int start,
		       unsigned int first, unsigned int budget,
		       int (*busy)(unsigned short, void *), void *ctx,
		       unsigned short *selected)
{
	unsigned int i;

	if (!ports || !order || !count || count > 65535 || start >= count ||
	    first > count || first > budget || !busy || !selected)
		return PSNAT_INVALID;

	for (i = first; i < count && i < budget; i++) {
		unsigned int off = order[i];
		unsigned int idx;
		unsigned short port;

		if (off >= count)
			return PSNAT_INVALID;
		idx = start + off;
		if (idx >= count)
			idx -= count;
		port = ports[idx];
		if (!port)
			return PSNAT_INVALID;
		if (!busy(port, ctx)) {
			*selected = port;
			return PSNAT_FOUND;
		}
	}

	return i == count ? PSNAT_EXHAUSTED : PSNAT_BUDGET;
}

static inline enum psnat_result
psnat_select_order(const unsigned short *ports, const unsigned short *order,
		  unsigned int count, unsigned int start, unsigned int budget,
		  int (*busy)(unsigned short, void *), void *ctx,
		  unsigned short *selected)
{
	return psnat_select_order_from(ports, order, count, start, 0, budget,
				      busy, ctx, selected);
}

/* Caller supplies immutable, unique, allowed host-order ports, excluding
 * reservations, and a prevalidated step coprime to count. An availability
 * check alone does NOT reserve a tuple. Wrap the index, never the port.
 */
static inline enum psnat_result
psnat_select(const unsigned short *ports, unsigned int count,
	    unsigned int start, unsigned int step, unsigned int budget,
	    int (*busy)(unsigned short, void *), void *ctx,
	    unsigned short *selected)
{
	unsigned int i;

	if (!ports || !count || count > 65535 || start >= count ||
	    !step || step > count || !busy || !selected)
		return PSNAT_INVALID;

	for (i = 0; i < count && i < budget; i++) {
		unsigned short port = ports[start];

		if (!port)
			return PSNAT_INVALID;
		if (!busy(port, ctx)) {
			*selected = port;
			return PSNAT_FOUND;
		}
		start += step;
		if (start >= count)
			start -= count;
	}

	return i == count ? PSNAT_EXHAUSTED : PSNAT_BUDGET;
}

#endif
