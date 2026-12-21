# SPDX-License-Identifier: GPL-2.0-only
KDIR ?= /lib/modules/$(shell uname -r)/build
OUT := $(CURDIR)/build
PROBE := $(OUT)/probe

.PHONY: test ctl netns kmod-netns vm-test coverage probe kmod clean
test: $(OUT)/selector-test $(OUT)/concurrent $(OUT)/claim-lifecycle $(OUT)/eim-lifecycle $(OUT)/mape-snat-ctl $(OUT)/ctl-dump
	$(OUT)/selector-test
	$(OUT)/concurrent
	$(OUT)/claim-lifecycle
	$(OUT)/eim-lifecycle
	$(OUT)/ctl-dump
	python3 tests/ctl_dump.py

ctl: $(OUT)/mape-snat-ctl

$(OUT)/ctl-dump: tests/ctl_dump.c tools/mape-snat-ctl.c kernel/mape_snat_uapi.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -Ikernel $< -o $@

$(OUT)/mape-snat-ctl: tools/mape-snat-ctl.c kernel/mape_snat_uapi.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -Ikernel $< -o $@

$(OUT)/claim-lifecycle: tests/claim_lifecycle.c kernel/selector.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -pthread -Ikernel $< -o $@

$(OUT)/eim-lifecycle: tests/eim_lifecycle.c kernel/selector.h kernel/mape_snat_uapi.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -pthread -Ikernel $< -o $@

$(OUT)/concurrent: tests/concurrent.c kernel/selector.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -pthread -Ikernel $< -o $@

$(OUT)/selector-test: tests/selector.c kernel/selector.h kernel/mape_snat_uapi.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -Ikernel $< -o $@

coverage: $(OUT)/coverage
	@$<

$(OUT)/coverage: benchmarks/coverage.c kernel/selector.h
	@mkdir -p $(OUT)
	@$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -Ikernel $< -o $@

netns:
	python3 tests/netns.py

kmod-netns:
	python3 tests/kmod_netns.py

vm-test:
	sh tools/run-vm-test.sh

kmod: probe

probe:
	mkdir -p $(PROBE)
	cp kernel/Kbuild kernel/mape_probe.c kernel/mape_snat.c kernel/mape_snat_uapi.h kernel/selector.h $(PROBE)/
	$(MAKE) -C "$(KDIR)" M="$(PROBE)" modules
	@for symbol in nf_conntrack_tuple_taken nf_nat_setup_info; do \
		$(CROSS_COMPILE)nm -u $(PROBE)/mape_probe.ko | grep -w "$$symbol" || exit 1; \
	done
	@for symbol in nf_conntrack_tuple_taken nf_nat_setup_info nf_nat_ipv4_register_fn nf_nat_ipv4_unregister_fn nf_register_net_hook nf_unregister_net_hook nf_ct_netns_get nf_ct_netns_put genl_register_family register_pernet_subsys; do \
		$(CROSS_COMPILE)nm -u $(PROBE)/mape_snat.ko | grep -w "$$symbol" || exit 1; \
	done

clean:
	rm -rf -- "$(OUT)"
