# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=zte-wlan-caldata
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

include $(INCLUDE_DIR)/package.mk

define Package/zte-wlan-caldata
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=ZTE MT7916/MT7915 factory WLAN EEPROM calibration extractor
  DEPENDS:=@TARGET_zte +zte-core
  PROVIDES:=zte-mtwifi-support
endef

define Package/zte-wlan-caldata/description
  Read-only factory calibration extractor (linked via /usr/sbin/zte-core) for
  MediaTek MT7916/MT7915 radios on ZTE ZX279133 / ZX279132 ONUs. Extracts the
  4 KiB per-unit EEPROM image from raw or JFFS2 "wlan" MTD partitions with
  JFFS2 CRC32 verification and seeds board-unique 2.4 GHz / 5 GHz MAC addresses
  from "parameter tags" (TAGH0201) in RAM without modifying flash.
endef

define Build/Prepare
endef

define Build/Compile
endef

define Package/zte-wlan-caldata/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(LN) zte-core $(1)/usr/sbin/zte-wlan-caldata
endef

$(eval $(call BuildPackage,zte-wlan-caldata))
