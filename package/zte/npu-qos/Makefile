# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=npu-qos
PKG_RELEASE:=3
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/npu-qos
  SECTION:=net
  CATEGORY:=Network
  TITLE:=ZX279133/ZX279132 managed NPU USCH/SSCH shaper control
  DEPENDS:=@TARGET_zte_zx279133 +kmod-zte-npu +zte-core
endef

define Package/npu-qos/description
 Production binary ioctl control client for the ZX279133/ZX279132 managed NPU
 USCH/SSCH shaper API across SR1010 and PON ONUs (STAR SG350H, F7005MV3, G7615).
endef

define Build/Prepare
endef

define Build/Compile
endef

define Package/npu-qos/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(LN) zte-core $(1)/usr/sbin/npu-qos
endef

$(eval $(call BuildPackage,npu-qos))
