# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=zte-core
PKG_VERSION:=3.0.2
PKG_RELEASE:=33
PKG_LICENSE:=GPL-2.0-only

PKG_FILE_DEPENDS := \
	$(TOPDIR)/package/zte/zte-rs \
	$(CURDIR)/files

include $(INCLUDE_DIR)/package.mk

define Package/zte-core
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=ZWRT-OS 2.0 / ZTE ZX279133 unified pure-Rust multi-call control binary
  DEPENDS:=@TARGET_zte_zx279133 +kmod-zte-npu +kmod-zte-fnoffload +libgcc +usign +curl +ca-bundle
endef

define Package/zte-core/description
  Production hardware control and signed updates for OpenWrt. The native OS
  and standalone cockpit are not part of the production image.
endef

define Package/zte-core/conffiles
/etc/config/zte_ota
endef

define Package/zte-core/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || { [ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload >/dev/null 2>&1; } || true
endef

define Build/Prepare
	rm -rf $(PKG_BUILD_DIR)/zte-rs
	mkdir -p $(PKG_BUILD_DIR)/zte-rs
	$(CP) $(TOPDIR)/package/zte/zte-rs/Cargo.toml $(PKG_BUILD_DIR)/zte-rs/
	$(CP) $(TOPDIR)/package/zte/zte-rs/Cargo.lock $(PKG_BUILD_DIR)/zte-rs/
	$(CP) $(TOPDIR)/package/zte/zte-rs/crates $(PKG_BUILD_DIR)/zte-rs/
endef

define Build/Configure
endef

define Build/Compile
	env \
		PATH="$(HOME)/.cargo/bin:$(PATH)" \
		STAGING_DIR="$(STAGING_DIR)" \
		CARGO_TARGET_DIR="$(PKG_BUILD_DIR)/target" \
		CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$(TARGET_CC)" \
		RUSTFLAGS="-C target-feature=-crt-static -C link-arg=-Wl,--gc-sections -C link-arg=-Wl,--as-needed" \
		cargo build --release --offline --locked -p zte-core-bin --no-default-features --features production \
			--manifest-path $(PKG_BUILD_DIR)/zte-rs/Cargo.toml \
			--bin zte-core \
			--target aarch64-unknown-linux-musl
endef

ZWRT_BUILD_ID ?= $(shell git -C "$(TOPDIR)" rev-parse --verify HEAD 2>/dev/null)
APPLET_TABLE := $(TOPDIR)/package/zte/zte-rs/crates/zte-core-bin/applets.list
core_links = $(shell awk '$$1=="production" && $$4=="$(1)" {print $$2}' $(APPLET_TABLE))

define Package/zte-core/install
	$(INSTALL_DIR) $(1)/sbin $(1)/usr/sbin $(1)/usr/libexec \
		$(1)/etc/config $(1)/usr/libexec/rpcd $(1)/usr/share/rpcd/acl.d \
		$(1)/etc/hotplug.d/iface $(1)/etc/uci-defaults
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/target/aarch64-unknown-linux-musl/release/zte-core $(1)/usr/sbin/zte-core
	$(LN) /usr/sbin/zte-core $(1)/sbin/zwrt-core
	$(foreach app,$(call core_links,sbin),$(LN) zte-core $(1)/usr/sbin/$(app);)
	$(foreach app,$(call core_links,libexec),$(LN) ../sbin/zte-core $(1)/usr/libexec/$(app);)
	$(INSTALL_DIR) $(1)/etc/init.d $(1)/usr/share/zte-ota/keys
	python3 -c 'import re, sys; sys.exit(0 if re.fullmatch(r"[0-9a-f]{40}", sys.argv[1]) else 1)' "$(ZWRT_BUILD_ID)"
	printf '%s\n' "$(ZWRT_BUILD_ID)" > $(1)/etc/zwrt_build
	$(INSTALL_BIN) ./files/etc/init.d/zte-ota-confirm $(1)/etc/init.d/zte-ota-confirm
	if [ -f ./files/usr/share/zte-ota/keys/release-current.pub ]; then \
		$(INSTALL_DATA) ./files/usr/share/zte-ota/keys/release-current.pub $(1)/usr/share/zte-ota/keys/; \
	fi
	$(INSTALL_CONF) ./files/etc/config/zte_ota $(1)/etc/config/zte_ota
	$(INSTALL_BIN) ./files/usr/libexec/rpcd/luci.zte-ota $(1)/usr/libexec/rpcd/luci.zte-ota
	$(INSTALL_DATA) ./files/usr/share/rpcd/acl.d/luci-zte-ota.json $(1)/usr/share/rpcd/acl.d/luci-zte-ota.json
	$(INSTALL_DATA) ./files/etc/hotplug.d/iface/99-zte-ota-check $(1)/etc/hotplug.d/iface/99-zte-ota-check
	$(INSTALL_BIN) ./files/etc/uci-defaults/98-zte-ota-mirror-migrate $(1)/etc/uci-defaults/98-zte-ota-mirror-migrate
	$(INSTALL_BIN) ./files/etc/uci-defaults/99-zte-ota-cron $(1)/etc/uci-defaults/99-zte-ota-cron
endef

$(eval $(call BuildPackage,zte-core))
