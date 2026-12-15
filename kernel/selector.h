/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MAPE_SELECTOR_H
#define MAPE_SELECTOR_H

/* Caller supplies immutable, unique, allowed host-order ports, excluding
 * reservations. An availability check is NOT a reservation. Never wrap to
 * an unassigned numeric port; wrap the index in the allowed set instead.
 */
enum mape_result {
	MAPE_FOUND,
	MAPE_EXHAUSTED,
	MAPE_BUDGET,
	MAPE_INVALID,
};

static inline enum mape_result
mape_select(const unsigned short *ports, unsigned int count,
	    unsigned int start, unsigned int budget,
	    int (*busy)(unsigned short, void *), void *ctx,
	    unsigned short *selected)
{
	unsigned int i;

	if (!ports || !count || count > 65535 || start >= count ||
	    !busy || !selected)
		return MAPE_INVALID;

	for (i = 0; i < count && i < budget; i++) {
		unsigned short port = ports[start];

		if (!port)
			return MAPE_INVALID;
		if (!busy(port, ctx)) {
			*selected = port;
			return MAPE_FOUND;
		}
		if (++start == count)
			start = 0;
	}

	return i == count ? MAPE_EXHAUSTED : MAPE_BUDGET;
}

#endif
