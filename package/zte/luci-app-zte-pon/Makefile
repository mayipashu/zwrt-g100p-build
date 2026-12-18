# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI Support for ZTE ZX279133 Native PON v4.0 (SHM & Precision UI)
LUCI_DEPENDS:=+luci-base +zte-pon-tools +zte-core
LUCI_PKGARCH:=all

PKG_NAME:=luci-app-zte-pon
PKG_VERSION:=4.0.0
PKG_RELEASE:=11
PKG_LICENSE:=GPL-2.0-only

define Package/luci-app-zte-pon/conffiles
/etc/config/zwrt-olt
endef

define Build/Prepare/luci-app-zte-pon
	rm -f $(PKG_BUILD_DIR)/root/usr/sbin/zte-pon-mgr
	$(LN) zte-core $(PKG_BUILD_DIR)/root/usr/sbin/zte-pon-mgr
endef

define Package/luci-app-zte-pon/postinst
chmod 0755 "$${IPKG_INSTROOT}/usr/libexec/rpcd/luci.zte-pon" "$${IPKG_INSTROOT}/etc/init.d/zwrt-olt" 2>/dev/null || true
[ -n "$${IPKG_INSTROOT}" ] || { \
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/ucitrack reload 2>/dev/null || true
	/etc/init.d/rpcd reload 2>/dev/null || true
	exit 0
}
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
