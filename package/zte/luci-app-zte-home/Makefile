# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

LUCI_TITLE:=FerroOS 3.0 Flagship Homepage (网络总览)
LUCI_DESCRIPTION:=Native LuCI 25.12 homepage for FerroOS 3.0 with live optical topology, WAN throughput chart, hardware telemetry, physical ports, active apps, and integrated one-click OTA upgrades
LUCI_DEPENDS:=+luci-base +rpcd +zte-pon-tools +zte-core
LUCI_PKGARCH:=all

PKG_NAME:=luci-app-zte-home
PKG_VERSION:=3.0.2
PKG_RELEASE:=8
PKG_LICENSE:=GPL-2.0-only

define Package/luci-app-zte-home/postinst
[ -n "$${IPKG_INSTROOT}" ] || { \
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd reload 2>/dev/null
	exit 0
}
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
