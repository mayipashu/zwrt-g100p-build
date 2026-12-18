include $(TOPDIR)/rules.mk

PKG_NAME:=zte-miniolt
PKG_VERSION:=1.0.0
PKG_RELEASE:=4
PKG_LICENSE:=GPL-2.0-only
PKG_FILE_DEPENDS:=$(CURDIR)/files $(CURDIR)/src

# libctsgw.so is a freestanding ARM32 hard-float DSO already stripped by lld;
# prevent aarch64 TARGET_CROSS strip from rejecting foreign ELF32 objects.
RSTRIP:=:

include $(INCLUDE_DIR)/package.mk

define Package/zte-miniolt
  SECTION:=net
  CATEGORY:=Network
  TITLE:=ZTE ZX279201 companion mini-OLT service, libctsgw shim and CLI
  DEPENDS:=@TARGET_zte +kmod-zte-zx279201 +zte-pon-tools
endef

define Package/zte-miniolt/description
  Optional service wrapper, freestanding ARM32hf libctsgw.so shim, laser-safe
  supervisor and status CLI for ZTE ZX279201 companion mini-OLT hardware.
  Discovers hardware dynamically via /sys/bus/spi/drivers/zx279201 and remains
  inactive (1490nm downstream laser disabled) unless explicitly enabled.
endef

define Package/zte-miniolt/conffiles
/etc/config/zte-miniolt
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
	clang --target=armv7a-linux-gnueabihf -marm -mfloat-abi=hard -mfpu=vfpv3-d16 \
		-ffreestanding -O2 -ffunction-sections -fdata-sections -Wall -Wextra -Werror -fno-builtin \
		-fPIC -shared -nostdlib -fuse-ld=lld \
		-Wl,-soname,libctsgw.so -Wl,--hash-style=both -Wl,--gc-sections -Wl,--strip-all \
		-o $(PKG_BUILD_DIR)/libctsgw.so $(CURDIR)/src/libctsgw.c
endef

define Package/zte-miniolt/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/lib/upgrade/keep.d \
		$(1)/usr/sbin $(1)/usr/libexec/zte-miniolt/lib
	$(INSTALL_CONF) ./files/zte-miniolt.config $(1)/etc/config/zte-miniolt
	$(INSTALL_BIN) ./files/zte-miniolt.init $(1)/etc/init.d/zte-miniolt
	$(INSTALL_DATA) ./files/zte-miniolt.keep $(1)/lib/upgrade/keep.d/zte-miniolt
	$(INSTALL_BIN) ./files/zte-miniolt-ctl $(1)/usr/sbin/zte-miniolt-ctl
	$(INSTALL_BIN) ./files/run-miniolt.sh $(1)/usr/libexec/zte-miniolt/run-miniolt.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/libctsgw.so $(1)/usr/libexec/zte-miniolt/lib/libctsgw.so
endef

$(eval $(call BuildPackage,zte-miniolt))
