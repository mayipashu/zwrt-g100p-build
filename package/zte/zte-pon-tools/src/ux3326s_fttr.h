/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ZTE ZXEN G100S-17N3 FTTR Downstream Optical (UX3326S @ I2C-1 0x60) &
 * ZX279201 Mini-OLT Telemetry / Safe Calibration Module (C11).
 *
 * Designed for direct drop-in integration into package/zte/zte-pon-tools/src/
 * (compiled into /usr/sbin/zte-ponctl alongside ponctl.c; optional mtd3 RO
 * extraction reuses the mount helper pattern from zte-core/src/pon_calibrate.c).
 */
#ifndef ZTE_UX3326S_FTTR_H
#define ZTE_UX3326S_FTTR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZTE_FTTR_I2C_BUS_DEFAULT	1
#define ZTE_FTTR_UX3326S_ADDR		0x60U /* 7-bit I2C addr (8-bit 0xC0) */
#define ZTE_ZX201_SPI_ROOT		"/sys/bus/spi/devices"
#define ZTE_FTTR_SYSFS_PATH		"/sys/devices/platform/soc/19000000.ethernet/zx279201_fttr"
#define ZTE_FTTR_CTRL_PATH		"/sys/devices/platform/soc/19000000.ethernet/zx279201_fttr_ctrl"
#define ZTE_FTTR_CALIB_STATE		"/var/run/zte-fttr-calib.state"
#define ZTE_FTTR_MINIOLT_STATE		"/var/run/zte-miniolt/state.json"

/* Factory calibration blob: mtd3 ("parameter tags") /bob_ux3326s.bin */
#define ZTE_FTTR_CALIB_FILE_SIZE	5744U /* 0x1670 */
#define ZTE_FTTR_CALIB_PAYLOAD_SIZE	5740U /* 0x166c (last 4B = IEEE CRC32 LE) */

/* Verified bob_ux3326s.bin offsets (UX3326S.ko:load_A2_Table_to_UX3326S) */
#define UX3326S_OFF_LOWER_A2		0x0100U /* 108 B -> lower 0x00..0x6B */
#define UX3326S_LEN_LOWER_A2		108U
#define UX3326S_OFF_PAGE80		0x0200U /*  44 B -> page 0x80 0x80..0xAB */
#define UX3326S_LEN_PAGE80		44U
#define UX3326S_OFF_PAGE81		0x0A00U /*  84 x 10b -> 105 B @ page 0x81 0x80 */
#define UX3326S_CNT_PAGE81		84U
#define UX3326S_LEN_PAGE81		105U
#define UX3326S_OFF_PAGE82		0x0B00U /*  84 x 10b -> 105 B @ page 0x82 0x80 */
#define UX3326S_CNT_PAGE82		84U
#define UX3326S_LEN_PAGE82		105U
#define UX3326S_OFF_PAGE84		0x0C00U /*  42 x 10b ->  53 B @ page 0x84 0x80 */
#define UX3326S_CNT_PAGE84		42U
#define UX3326S_LEN_PAGE84		53U
#define UX3326S_OFF_PAGE83		0x0D00U /*  42 x 10b ->  53 B @ page 0x83 0x80 */
#define UX3326S_CNT_PAGE83		42U
#define UX3326S_LEN_PAGE83		53U
#define UX3326S_OFF_PAGE85		0x0F00U /*  42 x  6b ->  32 B @ page 0x85 0x80 */
#define UX3326S_CNT_PAGE85		42U
#define UX3326S_LEN_PAGE85		32U

/* UX3326S I2C register coordinates */
#define UX3326S_REG_CALIB_COEFF_START	0x2cU /* 0x2C..0x53 non-zero when calibrated */
#define UX3326S_REG_CALIB_COEFF_LEN	40U
#define UX3326S_REG_DDM_START		0x6dU /* 0x6D..0x76: Temp/Vcc/Bias/TX/RX */
#define UX3326S_REG_DDM_LEN		10U
#define UX3326S_REG_PASSWD0		0x7bU /* {0x66, 0x99, 0x55, 0xAA} */
#define UX3326S_REG_PAGE_SEL		0x7fU
#define UX3326S_REG_P80_LATCH		0x90U /* bit 3 latch pulse */
#define UX3326S_REG_P80_CHIP_ID		0xc4U /* 7B ASCII "UX3326S" */

struct zte_fttr_zx201_state {
	bool present;
	bool ready;
	uint16_t flags;
	uint32_t chip_id;
	char uid[32];
	uint32_t miniolt_status;
	uint32_t init_sta;
	uint32_t optical_state;
	uint32_t serdes_rst;
	bool pon_abs;
	bool bob_reset_n;
	bool tx_disable;
	bool fttr_ctrl_en;
	uint32_t pon_serdes_mode;
	uint32_t serdes_pll;
	uint32_t serdes_rxlos;
	uint32_t die_temp_efuse;
	uint32_t die_temp_raw;
};

struct zte_fttr_ux3326s_state {
	bool present;
	int i2c_bus;
	uint8_t i2c_addr;
	char chip[16];
	bool calibrated;
	char calib_status[24];
	char calib_part[24];
	uint32_t calib_bytes;
	bool has_raw_ddm;
	uint8_t raw_ddm[UX3326S_REG_DDM_LEN];
	bool valid_ddm;
	double temp_c;
	double vcc_v;
	double tx_bias_ma;
	double tx_power_dbm;
	double rx_power_dbm;
};

struct zte_fttr_status {
	bool present;
	char mode[32];          /* "gpon_sym_2g5" (hardware capability) */
	char miniolt_phase[24];
	bool onu_counts_valid;
	uint32_t onu_online;
	uint32_t onu_total;
	struct zte_fttr_zx201_state zx201;
	struct zte_fttr_ux3326s_state bosa;
};

struct zte_fttr_calib_result {
	char chip_id[12];
	uint32_t crc_stored;
	uint32_t crc_computed;
	uint32_t bytes_written;
	uint32_t pages_verified;
	bool already_calibrated;
};

/* Pure math & validation helpers (host-testable without hardware) */
uint32_t ux3326s_crc32_ieee(const uint8_t *buf, size_t len);
int ux3326s_validate_calib_blob(const uint8_t *buf, size_t len,
				uint32_t *crc_stored_out,
				uint32_t *crc_calc_out);
size_t ux3326s_pack_10bit(const uint8_t *src_be16, uint8_t *dst, size_t count);
size_t ux3326s_pack_6bit(const uint8_t *src_u16, uint8_t *dst, size_t count);
bool ux3326s_decode_ddm(const uint8_t raw_6d[UX3326S_REG_DDM_LEN],
			bool calibrated, struct zte_fttr_ux3326s_state *out);

/* Live telemetry & JSON serialization */
bool zte_fttr_parse_sysfs_file(const char *path,
			       struct zte_fttr_zx201_state *out);
bool zte_zx201_read_links(const char *root, char *buf, size_t size);
bool zte_fttr_find_spi_attr(const char *root, const char *attr_name,
			    char *path_out, size_t path_sz);
bool zte_fttr_read_spi(const char *root, struct zte_fttr_zx201_state *out);
bool zte_fttr_probe_ux3326s(int bus, uint8_t addr,
			    struct zte_fttr_ux3326s_state *out);
void zte_fttr_collect_status(int bus_override, const char *sysfs_override,
			     struct zte_fttr_status *out);
int zte_fttr_format_json(const struct zte_fttr_status *st,
			 char *out, size_t out_sz);

/* Safe opt-in calibration (always asserts tx_disable=1, never enables laser) */
int zte_fttr_calibrate_from_file(const char *blob_path, int bus,
				 bool force, bool verify_readback,
				 struct zte_fttr_calib_result *res_out);
int zte_fttr_calibrate_auto_mtd3(int bus, bool force, bool verify_readback,
				 struct zte_fttr_calib_result *res_out);

#endif /* ZTE_UX3326S_FTTR_H */
