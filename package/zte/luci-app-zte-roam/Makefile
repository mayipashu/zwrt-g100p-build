# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

LUCI_TITLE:=ZTE FTTR Seamless Roaming (802.11k/v + MLD + FDB)
LUCI_DESCRIPTION:=OEM-aligned 802.11k/11v bidirectional MLD steering, anti-bounce protection, kernel-FDB-verified cross-AP stale STA eviction, and live roaming telemetry
LUCI_DEPENDS:=+luci-base +usteer
LUCI_PKGARCH:=all

PKG_NAME:=luci-app-zte-roam
PKG_VERSION:=1.0.0
PKG_RELEASE:=5
PKG_LICENSE:=GPL-2.0-only

define Package/luci-app-zte-roam/conffiles
/etc/config/zte_roam
endef

define Package/luci-app-zte-roam/postinst
[ -n "$${IPKG_INSTROOT}" ] || { \
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/ucitrack reload 2>/dev/null
	/etc/init.d/rpcd reload 2>/dev/null
	exit 0
}
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
