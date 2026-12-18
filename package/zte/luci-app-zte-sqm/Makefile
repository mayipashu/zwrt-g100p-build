include $(TOPDIR)/rules.mk

LUCI_TITLE:=智能流量管理
LUCI_DESCRIPTION:=按设备查看应用流量、使用时长和定时上网策略
LUCI_DEPENDS:=@TARGET_zte_zx279133 +luci-base +sqm-npu-policy +zte-core
PKG_VERSION:=3.0.2
PKG_RELEASE:=19

define Build/Prepare/luci-app-zte-sqm
	rm -f $(PKG_BUILD_DIR)/root/usr/sbin/zte-npu-status \
		$(PKG_BUILD_DIR)/root/usr/sbin/zte-mru \
		$(PKG_BUILD_DIR)/root/usr/sbin/zte-wifi7
	$(LN) zte-core $(PKG_BUILD_DIR)/root/usr/sbin/zte-npu-status
	$(LN) zte-core $(PKG_BUILD_DIR)/root/usr/sbin/zte-mru
	$(LN) zte-core $(PKG_BUILD_DIR)/root/usr/sbin/zte-wifi7
endef

define Package/luci-app-zte-sqm/postinst
for helper in zte-npu-status zte-mru zte-wifi7; do
	[ -L "$${IPKG_INSTROOT}/usr/sbin/$$helper" ] || chmod 0755 "$${IPKG_INSTROOT}/usr/sbin/$$helper" || exit 1
done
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
