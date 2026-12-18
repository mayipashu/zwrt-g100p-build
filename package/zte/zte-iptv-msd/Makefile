# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=zte-iptv-msd
PKG_VERSION:=1.0.0
PKG_RELEASE:=4

PKG_MAINTAINER:=OpenWrt ZTE Port <dev@openwrt.org>
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/zte-iptv-msd
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Lightweight Multicast/FCC/RTSP to HTTP Unicast Hub for ZTE IPTV
  DEPENDS:=@TARGET_zte_zx279133 +zte-core
endef

define Package/zte-iptv-msd/description
  Ultra-lightweight Rust IPTV stream converter (linked via /usr/sbin/zte-core)
  combining bounded ring-buffer precache burst with Telecom/Unicom FCC fast
  channel change, RTP depacketization, and RTSP unicast replay proxy.
endef

define Package/zte-iptv-msd/conffiles
/etc/config/zte_msd
endef

define Build/Prepare
endef

define Build/Compile
endef

define Package/zte-iptv-msd/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(LN) zte-core $(1)/usr/sbin/zte-iptv-msd
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/zte-iptv-msd.config $(1)/etc/config/zte_msd
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/zte-iptv-msd.init $(1)/etc/init.d/zte-iptv-msd
endef

$(eval $(call BuildPackage,zte-iptv-msd))
