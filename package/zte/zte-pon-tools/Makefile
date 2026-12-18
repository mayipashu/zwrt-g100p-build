# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=zte-pon-tools
PKG_VERSION:=2.1
PKG_RELEASE:=15
PKG_FILE_DEPENDS:=$(CURDIR)/files $(CURDIR)/rpcd $(CURDIR)/src
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/zte-pon-tools
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=ZTE ZX279133 Native PON v2.1 Daemon, SeqLock SHM & RPCD Plugin
  DEPENDS:=@TARGET_zte +zte-core +kmod-zte-npu-pon +kmod-i2c-gpio +rpcd +libubus +libubox +libblobmsg-json +libjson-c
endef

define Package/zte-pon-tools/description
  Native zero-wrapper ZTE ZX279133 GPON/XG-PON/XGS-PON/10G-EPON control stack
  over /dev/zte-pon (linked via /usr/sbin/zte-core): C11 zte-pond with 4 KB
  SeqLock mmap telemetry, zero-fork native rpcd plugin (/usr/lib/rpcd/zte-pon.so),
  <2ms C11 zte-ponctl, Semtech GN28L95/GN28L96/GN28L97 & UX3326S calibration,
  and redacted .tar.gz diagnostics.
endef

define Package/zte-pon-tools/conffiles
/etc/config/pon
endef

define Package/zte-pon-tools/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || /etc/init.d/rpcd reload >/dev/null 2>&1 || true
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./rpcd/*.c ./rpcd/*.inc ./rpcd/*.h $(PKG_BUILD_DIR)/
	$(CP) ./src/zte_pon_shm.h $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_CPPFLAGS) -std=c11 -O2 -flto=auto \
		-ffunction-sections -fdata-sections -Wall -Wextra \
		-fPIC -shared -I$(PKG_BUILD_DIR) \
		$(TARGET_LDFLAGS) -flto=auto -Wl,--gc-sections -Wl,--as-needed \
		-o $(PKG_BUILD_DIR)/zte-pon.so $(PKG_BUILD_DIR)/rpcd_zte_pon.c \
		-lubus -lubox -lblobmsg_json -ljson-c
endef

define Package/zte-pon-tools/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/uci-defaults \
		$(1)/lib/preinit $(1)/usr/bin $(1)/usr/sbin $(1)/usr/lib/rpcd
	$(INSTALL_CONF) ./files/pon.config $(1)/etc/config/pon
	$(INSTALL_BIN) ./files/zte-pon-mac.init $(1)/etc/init.d/zte-pon-mac
	$(INSTALL_BIN) ./files/zte-pond.init $(1)/etc/init.d/zte-pond
	$(INSTALL_BIN) ./files/99-zte-onu-network $(1)/etc/uci-defaults/99-zte-onu-network
	$(INSTALL_DATA) ./files/99_09_zte_onu_diag $(1)/lib/preinit/99_09_zte_onu_diag
	$(INSTALL_BIN) ./files/zte-onu-diag $(1)/usr/bin/zte-onu-diag
	$(INSTALL_BIN) ./files/zte-pon-debug $(1)/usr/sbin/zte-pon-debug
	$(INSTALL_BIN) ./files/zte-onu-bridge-test $(1)/usr/sbin/zte-onu-bridge-test
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/zte-pon.so $(1)/usr/lib/rpcd/zte-pon.so
	$(LN) zte-core $(1)/usr/sbin/zte-pond
	$(LN) zte-core $(1)/usr/sbin/zte-ponctl
	$(LN) zte-core $(1)/usr/sbin/zte-pon-calibrate
	$(LN) ../sbin/zte-core $(1)/usr/bin/zte-pondctl
	$(LN) ../sbin/zte-core $(1)/usr/bin/pondctl
endef

$(eval $(call BuildPackage,zte-pon-tools))
