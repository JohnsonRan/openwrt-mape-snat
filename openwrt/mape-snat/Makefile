# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=mape-snat
PKG_VERSION:=0.1.0
PKG_RELEASE:=3
PKG_LICENSE:=GPL-2.0-only
PKG_EXTMOD_SUBDIRS:=kmod

include $(INCLUDE_DIR)/package.mk

define KernelPackage/mape-snat
  SUBMENU:=Netfilter Extensions
  TITLE:=Cross-block MAP-E source NAT kernel module
  DEPENDS:=+kmod-nf-conntrack +kmod-nf-nat
  FILES:=$(PKG_BUILD_DIR)/kmod/mape_snat.ko
  AUTOLOAD:=$(call AutoProbe,mape_snat)
endef

define KernelPackage/mape-snat/description
  Cross-block source NAT hook for IPv4 MAP-E interfaces with pending-claim
  tracking to reduce concurrent port allocation collisions across disjoint ranges.
endef

define Package/mape-snat-ctl
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  TITLE:=Control CLI for kmod-mape-snat
  DEPENDS:=+kmod-mape-snat
endef

define Package/mape-snat-ctl/description
  Zero-dependency Generic Netlink userspace control utility (/usr/sbin/mape-snat-ctl)
  for managing mape_snat kernel policies and diagnostics.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)/kmod $(PKG_BUILD_DIR)/tools
	$(CP) $(CURDIR)/../../kernel/mape_snat.c $(CURDIR)/../../kernel/mape_snat_uapi.h \
		$(CURDIR)/../../kernel/selector.h $(PKG_BUILD_DIR)/kmod/
	printf 'obj-m := mape_snat.o\n' > $(PKG_BUILD_DIR)/kmod/Kbuild
	$(CP) $(CURDIR)/../../tools/mape-snat-ctl.c $(PKG_BUILD_DIR)/tools/
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)/kmod" modules
	$(TARGET_CC) $(TARGET_CFLAGS) -std=c11 -Wall -Wextra -Werror \
		-I$(PKG_BUILD_DIR)/kmod $(TARGET_LDFLAGS) \
		$(PKG_BUILD_DIR)/tools/mape-snat-ctl.c -o $(PKG_BUILD_DIR)/mape-snat-ctl
endef

define Package/mape-snat-ctl/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/mape-snat-ctl $(1)/usr/sbin/mape-snat-ctl
endef

$(eval $(call KernelPackage,mape-snat))
$(eval $(call BuildPackage,mape-snat-ctl))
