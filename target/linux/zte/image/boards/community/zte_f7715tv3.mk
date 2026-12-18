# SPDX-License-Identifier: GPL-2.0-only
# Community board profile for ZTE ZXHN F7715TV3 (vid=6):
# ZX279133 (500..1200 MHz fixed Vcore rail), 512 MiB DDR, 256 MiB SPI-NAND,
# 1x 2.5GbE RTL8221B + 3x 1GbE, GN28L95 XG-PON BOSA, MT7993 Wi-Fi 7 BE3600
# (WOE DDR 32 MiB, no TCF), USB 2.0 + USB 3.0.

define Device/zte_f7715tv3
  $(Device/zte-xgpon-onu-nand-ubi)
  DEVICE_VENDOR := ZTE
  DEVICE_MODEL := ZXHN F7715TV3
  DEVICE_DTS := zx279133-zte-f7715tv3
  DEVICE_COMPAT_VERSION := 1.0
  DEVICE_COMPAT_MESSAGE := 256 MiB NAND single-system UBI layout (16 MiB kernel @ 0x1700000 + 213 MiB ubi)
  KERNEL_SIZE := 15360k
  DEVICE_PACKAGES += kmod-mt7996e kmod-mt7990-firmware wpad-openssl iw iwinfo uboot-envtools
  SUPPORTED_DEVICES := zte,f7715tv3 zte,zxhn-f7715tv3
endef
TARGET_DEVICES += zte_f7715tv3
