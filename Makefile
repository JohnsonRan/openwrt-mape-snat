# SPDX-License-Identifier: GPL-2.0-only
KDIR ?= /lib/modules/$(shell uname -r)/build
OUT := $(CURDIR)/build
PROBE := $(OUT)/probe

.PHONY: test netns coverage probe clean
test: $(OUT)/selector-test $(OUT)/concurrent
	$(OUT)/selector-test
	$(OUT)/concurrent

$(OUT)/concurrent: tests/concurrent.c kernel/selector.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -pthread -Ikernel $< -o $@

$(OUT)/selector-test: tests/selector.c kernel/selector.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -Ikernel $< -o $@

coverage: $(OUT)/coverage
	@$<

$(OUT)/coverage: benchmarks/coverage.c kernel/selector.h
	@mkdir -p $(OUT)
	@$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -Ikernel $< -o $@

netns:
	python3 tests/netns.py

probe:
	mkdir -p $(PROBE)
	cp kernel/Kbuild kernel/mape_probe.c kernel/selector.h $(PROBE)/
	$(MAKE) -C "$(KDIR)" M="$(PROBE)" modules
	@for symbol in nf_conntrack_tuple_taken nf_nat_setup_info; do \
		$(CROSS_COMPILE)nm -u $(PROBE)/mape_probe.ko | grep -w "$$symbol" || exit 1; \
	done

clean:
	rm -rf -- "$(OUT)"
