# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=sqm-npu-policy
PKG_RELEASE:=28
OAF_DB_COMPILER:=$(CURDIR)/scripts/compile-oaf-db.py
PKG_FILE_DEPENDS:=$(CURDIR)/files $(CURDIR)/src $(OAF_DB_COMPILER)
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/sqm-npu-policy
  SECTION:=net
  CATEGORY:=Network
  TITLE:=ZX279133/ZX279132 unified NPU SQM v5, ZOAF v2 DPI DB & C11 autorate
  DEPENDS:=@TARGET_zte_zx279133 +zte-core +npu-qos +nftables
endef

define Package/sqm-npu-policy/description
 Unified ZX279133/ZX279132 NPU hardware SQM v5 backend supporting 1000-slot
 PPU SRAM DPI (PC 10800..11799), unconditional 2028-bucket PLCR-4K across all
 5 boards, ZOAF v2 Chinese category/app feature DB (/usr/share/sqm-npu/oaf.db)
 with custom override, zero-NAND MAC behavior telemetry, fw4+NPU time-window
 MAC control, and C11 load-aware autorate.
endef

define Package/sqm-npu-policy/conffiles
/etc/config/sqm-npu
/etc/sqm-npu/custom_oaf.cfg
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	python3 $(OAF_DB_COMPILER) \
		-i $(PKG_BUILD_DIR)/signatures.src \
		-o $(PKG_BUILD_DIR)/oaf.db
endef

define Package/sqm-npu-policy/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/sqm-npu \
		$(1)/etc/hotplug.d/ntp $(1)/usr/sbin $(1)/usr/share/sqm-npu
	$(INSTALL_CONF) ./files/sqm-npu.config $(1)/etc/config/sqm-npu
	$(INSTALL_CONF) ./files/custom_oaf.cfg $(1)/etc/sqm-npu/custom_oaf.cfg
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/oaf.db $(1)/usr/share/sqm-npu/oaf.db
	$(INSTALL_BIN) ./files/sqm-npu.init $(1)/etc/init.d/sqm-npu
	$(INSTALL_DATA) ./files/etc/hotplug.d/ntp/30-sqm-npu-time-synced \
		$(1)/etc/hotplug.d/ntp/30-sqm-npu-time-synced
	$(LN) zte-core $(1)/usr/sbin/sqm-npu-ctl
	$(LN) zte-core $(1)/usr/sbin/sqm-npu-autorate
endef

$(eval $(call BuildPackage,sqm-npu-policy))
