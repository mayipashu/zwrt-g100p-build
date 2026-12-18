# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=zte-iptv-omcproxy
PKG_VERSION:=1.0.0
PKG_RELEASE:=3

PKG_MAINTAINER:=OpenWrt ZTE Port <dev@openwrt.org>
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/zte-iptv-omcproxy
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Lightweight pure-fw4 IGMPv2/v3 & MLDv2 multicast proxy for ZTE IPTV
  DEPENDS:=@TARGET_zte_zx279133 +zte-core
endef

define Package/zte-iptv-omcproxy/description
  Zero-dependency Rust IGMPv1/v2/v3 and IPv6 MLDv1/v2 multicast proxy
  (linked via /usr/sbin/zte-core) using Linux kernel MRT_INIT/MRT6_INIT
  multicast forwarding cache and native firewall4 (nftables) integration.
endef

define Package/zte-iptv-omcproxy/conffiles
/etc/config/zte_omcproxy
endef

define Build/Prepare
endef

define Build/Compile
endef

define Package/zte-iptv-omcproxy/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(LN) zte-core $(1)/usr/sbin/zte-iptv-omcproxy
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/zte-iptv-omcproxy.config $(1)/etc/config/zte_omcproxy
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/zte-iptv-omcproxy.init $(1)/etc/init.d/zte-iptv-omcproxy
endef

$(eval $(call BuildPackage,zte-iptv-omcproxy))
