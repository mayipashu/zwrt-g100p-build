/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ZTE ZXEN G100S-17N3 FTTR Downstream Optical (UX3326S @ I2C-1 0x60) &
 * ZX279201 Mini-OLT Telemetry / Safe Calibration Module (C11).
 *
 * Verified against:
 *  - OEM UX3326S.ko disassembly (BobConfigFileCRC32, filedata_to_reg10bit,
 *    filedata_to_reg6bit, load_A2_Table_to_UX3326S, init_UX3326S)
 *  - Live /dev/i2c-1 0x60 probe on ZTE ZXEN G100S-17N3 iStoreOS 25.12.6 v1.0.0
 *  - ZTE ZX279133 i2c-zx279133.c driver (32-byte hardware FIFO; reads chunked
 *    to <=16 bytes, calibration writes paced byte-by-byte with 1 ms delay)
 *  - Verified mtd3 ("parameter tags") /bob_ux3326s.bin (5744 B, IEEE CRC32 LE)
 */
#define _POSIX_C_SOURCE 200809L

#include "ux3326s_fttr.h"
#include "zte_pon_shm.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef __linux__
#include <fcntl.h>
#include <linux/i2c-dev.h>
#include <linux/i2c.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define UX3326S_I2C_READ_CHUNK		16U /* safely below ZX279133 32B FIFO */
#define UX3326S_PASSWD_LEN		4U
#define UX3326S_CHIP_ID_LEN		7U
#define UX3326S_CHIP_ID_MAGIC		"UX3326S"
#define UX3326S_DDM_FLOOR_DBM		(-40.0)

#ifdef __linux__
static const uint8_t ux3326s_unlock_seq[UX3326S_PASSWD_LEN] = {
	0x66U, 0x99U, 0x55U, 0xAAU
};

static void sleep_ms(unsigned int ms)
{
	struct timespec req;

	req.tv_sec = (time_t)(ms / 1000U);
	req.tv_nsec = (long)((ms % 1000U) * 1000000UL);
	while (nanosleep(&req, &req) == -1 && errno == EINTR)
		;
}
#endif

static void copy_str(char *dst, size_t dst_sz, const char *src)
{
	size_t n;

	if (!dst || dst_sz == 0U)
		return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	n = strlen(src);
	if (n >= dst_sz)
		n = dst_sz - 1U;
	memcpy(dst, src, n);
	dst[n] = '\0';
}

/* ---------------------------------------------------------------------------
 * Pure Math, Bit-Packing & Calibration Blob Validation (Host-Testable)
 * ------------------------------------------------------------------------- */

uint32_t ux3326s_crc32_ieee(const uint8_t *buf, size_t len)
{
	uint32_t crc = 0xffffffffU;
	size_t i;

	if (!buf)
		return 0U;

	for (i = 0U; i < len; i++) {
		unsigned int bit;

		crc ^= (uint32_t)buf[i];
		for (bit = 0U; bit < 8U; bit++) {
			if (crc & 1U)
				crc = (crc >> 1) ^ 0xedb88320U;
			else
				crc >>= 1;
		}
	}
	return crc ^ 0xffffffffU;
}

int ux3326s_validate_calib_blob(const uint8_t *buf, size_t len,
				uint32_t *crc_stored_out,
				uint32_t *crc_calc_out)
{
	uint32_t stored;
	uint32_t calc;

	if (!buf || len != ZTE_FTTR_CALIB_FILE_SIZE)
		return -EINVAL;

	stored = (uint32_t)buf[ZTE_FTTR_CALIB_PAYLOAD_SIZE + 0U] |
		 ((uint32_t)buf[ZTE_FTTR_CALIB_PAYLOAD_SIZE + 1U] << 8) |
		 ((uint32_t)buf[ZTE_FTTR_CALIB_PAYLOAD_SIZE + 2U] << 16) |
		 ((uint32_t)buf[ZTE_FTTR_CALIB_PAYLOAD_SIZE + 3U] << 24);
	calc = ux3326s_crc32_ieee(buf, ZTE_FTTR_CALIB_PAYLOAD_SIZE);

	if (crc_stored_out)
		*crc_stored_out = stored;
	if (crc_calc_out)
		*crc_calc_out = calc;

	return (stored == calc) ? 0 : -EBADMSG;
}

/*
 * Exact match to OEM UX3326S.ko:filedata_to_reg10bit():
 * Reads `count` big-endian 16-bit entries, masks low 10 bits, and packs them
 * MSB-first continuously into `dst` (84 -> 105 B; 42 -> 53 B with low 4b = 0).
 */
size_t ux3326s_pack_10bit(const uint8_t *src_be16, uint8_t *dst, size_t count)
{
	uint32_t acc = 0U;
	unsigned int bits = 0U;
	size_t i;
	size_t out_idx = 0U;

	if (!src_be16 || !dst)
		return 0U;

	for (i = 0U; i < count; i++) {
		uint32_t val = (((uint32_t)src_be16[2U * i] << 8) |
				(uint32_t)src_be16[2U * i + 1U]) & 0x3ffU;

		acc = (acc << 10) | val;
		bits += 10U;
		while (bits >= 8U) {
			bits -= 8U;
			dst[out_idx++] = (uint8_t)((acc >> bits) & 0xffU);
			acc = (bits == 0U) ? 0U : (acc & ((1U << bits) - 1U));
		}
	}
	if (bits > 0U)
		dst[out_idx++] = (uint8_t)((acc << (8U - bits)) & 0xffU);

	return out_idx;
}

/*
 * Exact match to OEM UX3326S.ko:filedata_to_reg6bit():
 * Extracts the low byte of each 16-bit word in `src_u16`, masks low 6 bits,
 * and packs them MSB-first continuously into `dst` (42 -> 32 B, low 4b = 0).
 */
size_t ux3326s_pack_6bit(const uint8_t *src_u16, uint8_t *dst, size_t count)
{
	uint32_t acc = 0U;
	unsigned int bits = 0U;
	size_t i;
	size_t out_idx = 0U;

	if (!src_u16 || !dst)
		return 0U;

	for (i = 0U; i < count; i++) {
		uint32_t val = (uint32_t)src_u16[2U * i + 1U] & 0x3fU;

		acc = (acc << 6) | val;
		bits += 6U;
		while (bits >= 8U) {
			bits -= 8U;
			dst[out_idx++] = (uint8_t)((acc >> bits) & 0xffU);
			acc = (bits == 0U) ? 0U : (acc & ((1U << bits) - 1U));
		}
	}
	if (bits > 0U)
		dst[out_idx++] = (uint8_t)((acc << (8U - bits)) & 0xffU);

	return out_idx;
}

bool ux3326s_decode_ddm(const uint8_t raw_6d[UX3326S_REG_DDM_LEN],
			bool calibrated, struct zte_fttr_ux3326s_state *out)
{
	int16_t temp_raw;
	uint16_t vcc_raw;
	uint16_t bias_raw;
	uint16_t tx_raw;
	uint16_t rx_raw;

	if (!raw_6d || !out)
		return false;

	memcpy(out->raw_ddm, raw_6d, UX3326S_REG_DDM_LEN);
	out->has_raw_ddm = true;
	out->calibrated = calibrated;

	if (!calibrated) {
		out->valid_ddm = false;
		out->temp_c = 0.0;
		out->vcc_v = 0.0;
		out->tx_bias_ma = 0.0;
		out->tx_power_dbm = 0.0;
		out->rx_power_dbm = 0.0;
		return false;
	}

	temp_raw = (int16_t)(((uint16_t)raw_6d[0] << 8) | (uint16_t)raw_6d[1]);
	vcc_raw = (uint16_t)(((uint16_t)raw_6d[2] << 8) | (uint16_t)raw_6d[3]);
	bias_raw = (uint16_t)(((uint16_t)raw_6d[4] << 8) | (uint16_t)raw_6d[5]);
	tx_raw = (uint16_t)(((uint16_t)raw_6d[6] << 8) | (uint16_t)raw_6d[7]);
	rx_raw = (uint16_t)(((uint16_t)raw_6d[8] << 8) | (uint16_t)raw_6d[9]);

	out->temp_c = (double)temp_raw / 256.0;
	out->vcc_v = (double)vcc_raw * 0.0001;
	out->tx_bias_ma = (double)bias_raw / 500.0;
	out->tx_power_dbm = (tx_raw == 0U) ?
		UX3326S_DDM_FLOOR_DBM : (10.0 * log10((double)tx_raw * 0.0001));
	out->rx_power_dbm = (rx_raw == 0U) ?
		UX3326S_DDM_FLOOR_DBM : (10.0 * log10((double)rx_raw * 0.0001));
	out->valid_ddm = true;
	return true;
}

/* ---------------------------------------------------------------------------
 * Sysfs & State File Parsers
 * ------------------------------------------------------------------------- */

struct zx201_attr {
	const char *name;
	char *value;
	size_t size;
};

/* Select the same compatible companion for every field in a snapshot. */
static bool zx201_read_attrs(const char *root, struct zx201_attr *attrs, size_t count)
{
	DIR *dir = opendir(root);
	struct dirent *entry;
	bool found = false;

	if (!dir)
		return false;
	while (!found && (entry = readdir(dir)) != NULL) {
		char path[512], compat[256];
		FILE *fp;
		size_t n;
		bool match = false;

		if (strncmp(entry->d_name, "spi", 3) != 0 ||
		    snprintf(path, sizeof(path), "%s/%s/of_node/compatible",
			     root, entry->d_name) >= (int)sizeof(path))
			continue;
		fp = fopen(path, "r");
		if (!fp)
			continue;
		n = fread(compat, 1, sizeof(compat) - 1, fp);
		bool complete = !ferror(fp) && n < sizeof(compat) - 1;
		fclose(fp);
		if (!complete)
			continue;
		compat[n] = 0;
		for (size_t pos = 0; pos < n; pos += strlen(compat + pos) + 1) {
			if (!strcmp(compat + pos, "zte,zx279201")) {
				match = true;
				break;
			}
		}
		if (!match)
			continue;
		for (size_t i = 0; i < count; i++) {
			struct zx201_attr *attr = &attrs[i];

			attr->value[0] = 0;
			if (snprintf(path, sizeof(path), "%s/%s/%s", root, entry->d_name,
				     attr->name) >= (int)sizeof(path))
				continue;
			fp = fopen(path, "r");
			if (!fp)
				continue;
			n = fread(attr->value, 1, attr->size - 1, fp);
			if (n && n < attr->size - 1 && !ferror(fp) && !memchr(attr->value, 0, n)) {
				attr->value[n] = 0;
				found = true;
			} else {
				attr->value[0] = 0;
			}
			fclose(fp);
		}
	}
	closedir(dir);
	return found;
}

bool zte_zx201_read_links(const char *root, char *buf, size_t size)
{
	struct zx201_attr attr = { "ethernet_links", buf, size };

	return root && buf && size > 1 && zx201_read_attrs(root, &attr, 1);
}

bool zte_fttr_find_spi_attr(const char *root, const char *attr_name,
			    char *path_out, size_t path_sz)
{
	DIR *dir;
	struct dirent *entry;

	if (!root || !attr_name || !*attr_name || !path_out || path_sz == 0U)
		return false;
	path_out[0] = '\0';

	dir = opendir(root);
	if (!dir)
		return false;
	while ((entry = readdir(dir)) != NULL) {
		char path[512], compat[256];
		FILE *fp;
		size_t n;
		bool match = false;

		if (strncmp(entry->d_name, "spi", 3) != 0 ||
		    snprintf(path, sizeof(path), "%s/%s/of_node/compatible",
			     root, entry->d_name) >= (int)sizeof(path))
			continue;
		fp = fopen(path, "r");
		if (!fp)
			continue;
		n = fread(compat, 1, sizeof(compat) - 1, fp);
		bool complete = !ferror(fp) && n < sizeof(compat) - 1;
		fclose(fp);
		if (!complete)
			continue;
		compat[n] = '\0';
		for (size_t pos = 0; pos < n; pos += strlen(compat + pos) + 1) {
			if (!strcmp(compat + pos, "zte,zx279201")) {
				match = true;
				break;
			}
		}
		if (!match)
			continue;
		if (snprintf(path, sizeof(path), "%s/%s/%s",
			     root, entry->d_name, attr_name) >= (int)sizeof(path))
			continue;
		fp = fopen(path, "r");
		if (fp) {
			fclose(fp);
			copy_str(path_out, path_sz, path);
			closedir(dir);
			return true;
		}
	}
	closedir(dir);
	return false;
}

static bool parse_u32_auto(const char *s, uint32_t *out_val);

static bool parse_fttr_kv_text(char *text, struct zte_fttr_zx201_state *out)
{
	char *line_save = NULL;
	char *line;
	bool parsed_any = false;

	if (!text || !out)
		return false;

	for (line = strtok_r(text, "\r\n", &line_save);
	     line != NULL;
	     line = strtok_r(NULL, "\r\n", &line_save)) {
		char *tok_save = NULL;
		char *tok = strtok_r(line, " \t", &tok_save);

		while (tok) {
			char *eq = strchr(tok, '=');

			if (eq) {
				uint32_t uval = 0U;
				const char *k = tok;
				const char *v = eq + 1;

				*eq = '\0';
				if (!strcmp(k, "uid")) {
					copy_str(out->uid, sizeof(out->uid), v);
					parsed_any = true;
				} else if (parse_u32_auto(v, &uval)) {
					if (!strcmp(k, "ready") && uval <= 1U) {
						out->flags |= ZTE_FTTR_READY_VALID;
						out->ready = (uval != 0U);
						parsed_any = true;
					} else if (!strcmp(k, "chip_id")) {
						out->chip_id = uval;
						parsed_any = true;
					} else if (!strcmp(k, "miniolt_status")) {
						out->miniolt_status = uval;
					} else if (!strcmp(k, "init_sta")) {
						out->init_sta = uval;
					} else if (!strcmp(k, "optical_state")) {
						out->optical_state = uval;
					} else if (!strcmp(k, "serdes_rst")) {
						out->serdes_rst = uval;
					} else if (!strcmp(k, "pon_abs")) {
						out->pon_abs = (uval != 0U);
					} else if (!strcmp(k, "bob_reset_n")) {
						out->bob_reset_n = (uval != 0U);
					} else if (!strcmp(k, "tx_disable") && uval <= 1U) {
						out->flags |= ZTE_FTTR_TX_VALID;
						out->tx_disable = (uval != 0U);
					} else if (!strcmp(k, "fttr_ctrl_en")) {
						out->fttr_ctrl_en = (uval != 0U);
					} else if (!strcmp(k, "pon_serdes_mode")) {
						out->pon_serdes_mode = uval;
					} else if (!strcmp(k, "serdes_pll")) {
						out->serdes_pll = uval;
					} else if (!strcmp(k, "serdes_rxlos")) {
						out->serdes_rxlos = uval;
					} else if (!strcmp(k, "die_temp_efuse")) {
						out->die_temp_efuse = uval;
					} else if (!strcmp(k, "die_temp_raw")) {
						out->die_temp_raw = uval;
					}
				}
			}
			tok = strtok_r(NULL, " \t", &tok_save);
		}
	}

	return parsed_any;
}

bool zte_fttr_read_spi(const char *root, struct zte_fttr_zx201_state *out)
{
	char serdes[128], gpon[96], fstatus[768];
	char enabled[2], pll[2], los[2], cdr[2], urxr[2], udbr[2], extra;
	struct zx201_attr attrs[] = {
		{ "miniolt_serdes", serdes, sizeof(serdes) },
		{ "miniolt_gpon", gpon, sizeof(gpon) },
		{ "fttr_status", fstatus, sizeof(fstatus) },
	};

	if (!out)
		return false;
	memset(out, 0, sizeof(*out));
	if (!root || !zx201_read_attrs(root, attrs, sizeof(attrs) / sizeof(attrs[0])))
		return false;

	/* Match the driver's complete read-only snapshots. Do not derive
	 * laser state, peer counts or link readiness from these bits. */
	if (sscanf(serdes, "enabled=%1[01] pll_locked=%1[01] rx_los=%1[01] cdr_locked=%1[01] %c",
		   enabled, pll, los, cdr, &extra) == 4)
		out->flags = ZTE_FTTR_SERDES_VALID |
			(*enabled == '1' ? ZTE_FTTR_ENABLED : 0) |
			(*pll == '1' ? ZTE_FTTR_PLL_LOCKED : 0) |
			(*los == '1' ? ZTE_FTTR_RX_LOS : 0) |
			(*cdr == '1' ? ZTE_FTTR_CDR_LOCKED : 0);
	if (sscanf(gpon, "urxr_init_done=%1[01] udbr_init_done=%1[01] %c", urxr, udbr, &extra) == 2)
		out->flags |= ZTE_FTTR_GPON_VALID |
			(*urxr == '1' ? ZTE_FTTR_URXR_DONE : 0) |
			(*udbr == '1' ? ZTE_FTTR_UDBR_DONE : 0);
	if (fstatus[0] != '\0') {
		out->tx_disable = true;
		(void)parse_fttr_kv_text(fstatus, out);
	}
	out->present = out->flags != 0 || out->chip_id != 0U;
	return out->present;
}

static bool parse_u32_auto(const char *s, uint32_t *out_val)
{
	unsigned long v;
	char *endp = NULL;

	if (!s || !*s || !out_val)
		return false;

	errno = 0;
	v = strtoul(s, &endp, 0);
	if (errno != 0 || endp == s || *endp != '\0' || *s == '-' || v > UINT32_MAX)
		return false;

	*out_val = (uint32_t)v;
	return true;
}

bool zte_fttr_parse_sysfs_file(const char *path,
			       struct zte_fttr_zx201_state *out)
{
	FILE *fp;
	char buf[2048];
	size_t n;
	bool parsed_any;

	if (!out)
		return false;

	memset(out, 0, sizeof(*out));
	out->tx_disable = true; /* fail-safe default: laser OFF */

	if (!path || !*path)
		return false;

	fp = fopen(path, "r");
	if (!fp)
		return false;
	n = fread(buf, 1U, sizeof(buf) - 1U, fp);
	fclose(fp);
	buf[n] = '\0';

	parsed_any = parse_fttr_kv_text(buf, out);
	out->present = parsed_any && (out->ready || out->chip_id != 0U);
	return out->present;
}

static void read_calib_state_file(const char *path,
				  struct zte_fttr_ux3326s_state *bosa)
{
	FILE *fp;
	char line[256];

	if (!path || !bosa)
		return;

	fp = fopen(path, "r");
	if (!fp)
		return;

	while (fgets(line, sizeof(line), fp)) {
		char *nl = strpbrk(line, "\r\n");
		char *eq;

		if (nl)
			*nl = '\0';
		eq = strchr(line, '=');
		if (!eq)
			continue;
		*eq = '\0';
		if (!strcmp(line, "calib_status")) {
			copy_str(bosa->calib_status, sizeof(bosa->calib_status), eq + 1);
		} else if (!strcmp(line, "calib_part")) {
			copy_str(bosa->calib_part, sizeof(bosa->calib_part), eq + 1);
		} else if (!strcmp(line, "calib_bytes")) {
			uint32_t n = 0U;
			if (parse_u32_auto(eq + 1, &n))
				bosa->calib_bytes = n;
		} else if (!strcmp(line, "chip") && eq[1] != '\0') {
			copy_str(bosa->chip, sizeof(bosa->chip), eq + 1);
		}
	}

	fclose(fp);
}

/* ---------------------------------------------------------------------------
 * Linux I2C Low-Level Helpers (Read-Only Probe + Paced Calibration Upload)
 * ------------------------------------------------------------------------- */

#ifdef __linux__
static int i2c_open_bus(int bus)
{
	char devpath[32];

	if (bus < 0 || bus > 63)
		return -EINVAL;
	snprintf(devpath, sizeof(devpath), "/dev/i2c-%d", bus);
	return open(devpath, O_RDWR | O_CLOEXEC);
}

static int ux3326s_i2c_read_block(int fd, uint8_t addr, uint8_t reg,
				  uint8_t *buf, size_t len)
{
	size_t off = 0U;

	while (off < len) {
		uint8_t cur_reg = (uint8_t)(reg + off);
		size_t chunk = len - off;
		struct i2c_msg msgs[2];
		struct i2c_rdwr_ioctl_data rdwr;

		if (chunk > UX3326S_I2C_READ_CHUNK)
			chunk = UX3326S_I2C_READ_CHUNK;

		msgs[0].addr = addr;
		msgs[0].flags = 0U;
		msgs[0].len = 1U;
		msgs[0].buf = &cur_reg;

		msgs[1].addr = addr;
		msgs[1].flags = I2C_M_RD;
		msgs[1].len = (uint16_t)chunk;
		msgs[1].buf = buf + off;

		rdwr.msgs = msgs;
		rdwr.nmsgs = 2U;

		if (ioctl(fd, I2C_RDWR, &rdwr) < 0)
			return -errno;

		off += chunk;
	}
	return 0;
}

static int ux3326s_i2c_write_byte(int fd, uint8_t addr, uint8_t reg,
				  uint8_t val, unsigned int post_delay_ms)
{
	uint8_t frame[2];
	struct i2c_msg msg;
	struct i2c_rdwr_ioctl_data rdwr;

	frame[0] = reg;
	frame[1] = val;

	msg.addr = addr;
	msg.flags = 0U;
	msg.len = 2U;
	msg.buf = frame;

	rdwr.msgs = &msg;
	rdwr.nmsgs = 1U;

	if (ioctl(fd, I2C_RDWR, &rdwr) < 0)
		return -errno;

	if (post_delay_ms > 0U)
		sleep_ms(post_delay_ms);

	return 0;
}

static int ux3326s_i2c_write_seq(int fd, uint8_t addr, uint8_t start_reg,
				 const uint8_t *data, size_t len,
				 unsigned int per_byte_ms,
				 uint32_t *bytes_written)
{
	size_t i;

	for (i = 0U; i < len; i++) {
		int rc = ux3326s_i2c_write_byte(fd, addr,
						(uint8_t)(start_reg + i),
						data[i], per_byte_ms);
		if (rc < 0)
			return rc;
		if (bytes_written)
			(*bytes_written)++;
	}
	return 0;
}

static int ux3326s_select_page(int fd, uint8_t addr, uint8_t page)
{
	return ux3326s_i2c_write_byte(fd, addr, UX3326S_REG_PAGE_SEL, page, 5U);
}

static int ux3326s_verify_region(int fd, uint8_t addr, uint8_t start_reg,
				 const uint8_t *expected, size_t len)
{
	uint8_t rb[112];
	int rc;

	if (len > sizeof(rb))
		return -EINVAL;
	rc = ux3326s_i2c_read_block(fd, addr, start_reg, rb, len);
	if (rc < 0)
		return rc;
	return (memcmp(rb, expected, len) == 0) ? 0 : -EIO;
}

static int resolve_fttr_paths(char *ctrl_out, size_t ctrl_sz,
			      char *status_out, size_t status_sz)
{
	if (zte_fttr_find_spi_attr(ZTE_ZX201_SPI_ROOT, "fttr_ctrl", ctrl_out, ctrl_sz) &&
	    zte_fttr_find_spi_attr(ZTE_ZX201_SPI_ROOT, "fttr_status", status_out, status_sz))
		return 0;
	copy_str(ctrl_out, ctrl_sz, ZTE_FTTR_CTRL_PATH);
	copy_str(status_out, status_sz, ZTE_FTTR_SYSFS_PATH);
	return 0;
}

static int assert_laser_tx_disable(const char *ctrl_override)
{
	char ctrl_path[512], status_path[512];
	FILE *fp;
	struct zte_fttr_zx201_state verify_st;

	if (ctrl_override && *ctrl_override) {
		copy_str(ctrl_path, sizeof(ctrl_path), ctrl_override);
		if (!zte_fttr_find_spi_attr(ZTE_ZX201_SPI_ROOT, "fttr_status",
					    status_path, sizeof(status_path)))
			copy_str(status_path, sizeof(status_path), ZTE_FTTR_SYSFS_PATH);
	} else {
		resolve_fttr_paths(ctrl_path, sizeof(ctrl_path),
				   status_path, sizeof(status_path));
	}

	fp = fopen(ctrl_path, "w");
	if (!fp)
		return -errno;
	if (fputs("tx_disable=1\n", fp) == EOF || fclose(fp) != 0)
		return -EIO;

	if (!zte_fttr_parse_sysfs_file(status_path, &verify_st) ||
	    !(verify_st.flags & ZTE_FTTR_TX_VALID) || !verify_st.tx_disable)
		return -EACCES;

	return 0;
}

static void try_bob_reset_if_enabled(void)
{
	char ctrl_path[512], status_path[512];
	FILE *fp;

	resolve_fttr_paths(ctrl_path, sizeof(ctrl_path),
			   status_path, sizeof(status_path));
	fp = fopen(ctrl_path, "w");
	if (!fp)
		return;
	(void)fputs("bob_reset=1\n", fp);
	(void)fclose(fp);
}

static void write_calib_state_file(const char *path,
				   const struct zte_fttr_calib_result *res)
{
	FILE *fp;

	if (!path || !res)
		return;

	fp = fopen(path, "w");
	if (!fp)
		return;

	fprintf(fp,
		"chip=%s\n"
		"calib_status=%s\n"
		"calib_part=mtd3:parameter tags\n"
		"calib_bytes=%u\n"
		"crc32=0x%08x\n",
		res->chip_id[0] ? res->chip_id : UX3326S_CHIP_ID_MAGIC,
		res->already_calibrated ? "already_calibrated" : "calibrated",
		res->bytes_written,
		res->crc_computed);
	fclose(fp);
}
#endif /* __linux__ */

static bool coeffs_are_calibrated(const uint8_t coeff[UX3326S_REG_CALIB_COEFF_LEN])
{
	size_t i;

	for (i = 0U; i < UX3326S_REG_CALIB_COEFF_LEN; i++) {
		if (coeff[i] != 0U)
			return true;
	}
	return false;
}

/*
 * Strictly READ-ONLY UX3326S probe:
 *  - Reads Lower Page 0x2C..0x53 (40 B) to check calibration presence.
 *  - Reads Lower Page 0x6D..0x76 (10 B) for live DDM.
 *  - NEVER writes unlock password 0x7B..0x7E or page select 0x7F!
 */
bool zte_fttr_probe_ux3326s(int bus, uint8_t addr,
			    struct zte_fttr_ux3326s_state *out)
{
#ifdef __linux__
	int fd;
	uint8_t coeff[UX3326S_REG_CALIB_COEFF_LEN];
	uint8_t raw_ddm[UX3326S_REG_DDM_LEN];
	bool cal;
#endif

	if (!out)
		return false;

	memset(out, 0, sizeof(*out));
	out->i2c_bus = (bus >= 0) ? bus : ZTE_FTTR_I2C_BUS_DEFAULT;
	out->i2c_addr = (addr != 0U) ? addr : ZTE_FTTR_UX3326S_ADDR;
	copy_str(out->chip, sizeof(out->chip), UX3326S_CHIP_ID_MAGIC);
	copy_str(out->calib_status, sizeof(out->calib_status), "uncalibrated");
	copy_str(out->calib_part, sizeof(out->calib_part), "mtd3:parameter tags");

#ifdef __linux__
	fd = i2c_open_bus(out->i2c_bus);
	if (fd < 0)
		return false;

	if (ux3326s_i2c_read_block(fd, out->i2c_addr,
				   UX3326S_REG_CALIB_COEFF_START,
				   coeff, sizeof(coeff)) < 0 ||
	    ux3326s_i2c_read_block(fd, out->i2c_addr,
				   UX3326S_REG_DDM_START,
				   raw_ddm, sizeof(raw_ddm)) < 0) {
		close(fd);
		return false;
	}
	close(fd);

	out->present = true;
	cal = coeffs_are_calibrated(coeff);
	ux3326s_decode_ddm(raw_ddm, cal, out);
	copy_str(out->calib_status, sizeof(out->calib_status),
		 cal ? "calibrated" : "uncalibrated");
	read_calib_state_file(ZTE_FTTR_CALIB_STATE, out);
	if (!cal) {
		/* Hardware POR always overrides stale state file */
		copy_str(out->calib_status, sizeof(out->calib_status), "uncalibrated");
	}
	return true;
#else
	(void)coeffs_are_calibrated;
	read_calib_state_file(ZTE_FTTR_CALIB_STATE, out);
	return false;
#endif
}

static void read_miniolt_runtime_state(const char *path,
				       struct zte_fttr_status *out)
{
	FILE *fp;
	char buf[512];
	size_t n;
	const char *p;
	unsigned long online = 0, total = 0;
	bool has_online = false, has_total = false, active = false;

	if (!path || !out)
		return;
	fp = fopen(path, "r");
	if (!fp)
		return;
	n = fread(buf, 1U, sizeof(buf) - 1U, fp);
	fclose(fp);
	buf[n] = '\0';

	p = strstr(buf, "\"onu_online\":");
	if (p) {
		char *endp = NULL;
		online = strtoul(p + 13, &endp, 10);
		if (endp && endp != p + 13 && online <= 256UL)
			has_online = true;
	}
	p = strstr(buf, "\"onu_total\":");
	if (p) {
		char *endp = NULL;
		total = strtoul(p + 12, &endp, 10);
		if (endp && endp != p + 12 && total <= 256UL)
			has_total = true;
	}
	if (strstr(buf, "\"active\":true"))
		active = true;

	if (has_online && has_total && online <= total) {
		out->onu_counts_valid = true;
		out->onu_online = (uint32_t)online;
		out->onu_total = (uint32_t)total;
	}
	if (active)
		copy_str(out->miniolt_phase, sizeof(out->miniolt_phase), "active");
}

void zte_fttr_collect_status(int bus_override, const char *sysfs_override,
			     struct zte_fttr_status *out)
{
	const char *sysfs_path = (sysfs_override && *sysfs_override) ?
		sysfs_override : ZTE_FTTR_SYSFS_PATH;
	int bus = (bus_override >= 0) ? bus_override : ZTE_FTTR_I2C_BUS_DEFAULT;

	if (!out)
		return;

	memset(out, 0, sizeof(*out));
	copy_str(out->mode, sizeof(out->mode), "gpon_sym_2g5");
	copy_str(out->miniolt_phase, sizeof(out->miniolt_phase), "telemetry_only");

	if ((sysfs_override && *sysfs_override) ||
	    !zte_fttr_read_spi(ZTE_ZX201_SPI_ROOT, &out->zx201))
		zte_fttr_parse_sysfs_file(sysfs_path, &out->zx201);
	zte_fttr_probe_ux3326s(bus, ZTE_FTTR_UX3326S_ADDR, &out->bosa);
	if (out->bosa.calibrated)
		copy_str(out->miniolt_phase, sizeof(out->miniolt_phase), "calibrated");
	read_miniolt_runtime_state(ZTE_FTTR_MINIOLT_STATE, out);
	out->present = out->zx201.present || out->bosa.present;
}

/* ---------------------------------------------------------------------------
 * JSON Serialization
 * ------------------------------------------------------------------------- */

static int append_json_escaped(char *dst, size_t dst_sz, size_t *pos,
			       const char *s)
{
	size_t i;

	if (!s)
		s = "";
	for (i = 0U; s[i] != '\0'; i++) {
		unsigned char c = (unsigned char)s[i];
		const char *esc = NULL;

		if (c == '"')
			esc = "\\\"";
		else if (c == '\\')
			esc = "\\\\";
		else if (c == '\n')
			esc = "\\n";
		else if (c == '\r')
			esc = "\\r";
		else if (c == '\t')
			esc = "\\t";

		if (esc) {
			size_t elen = strlen(esc);
			if (*pos + elen >= dst_sz)
				return -ENOSPC;
			memcpy(dst + *pos, esc, elen);
			*pos += elen;
		} else if (c >= 0x20U) {
			if (*pos + 1U >= dst_sz)
				return -ENOSPC;
			dst[(*pos)++] = (char)c;
		}
	}
	if (*pos < dst_sz)
		dst[*pos] = '\0';
	return 0;
}

static int append_raw(char *dst, size_t dst_sz, size_t *pos, const char *s)
{
	size_t len = strlen(s);

	if (*pos + len >= dst_sz)
		return -ENOSPC;
	memcpy(dst + *pos, s, len);
	*pos += len;
	dst[*pos] = '\0';
	return 0;
}

static void format_ddm_double_or_null(bool valid, double val, int precision,
				      char *buf, size_t buf_sz)
{
	if (!valid || !isfinite(val)) {
		copy_str(buf, buf_sz, "null");
		return;
	}
	if (precision == 4)
		snprintf(buf, buf_sz, "%.4f", val);
	else
		snprintf(buf, buf_sz, "%.2f", val);
}

static const char *fttr_json_flag(bool valid, bool value)
{
	return !valid ? "null" : value ? "true" : "false";
}

int zte_fttr_format_json(const struct zte_fttr_status *st,
			 char *out, size_t out_sz)
{
	char num_buf[1024], chip_id[16] = "null";
	char online[12] = "null", total[12] = "null";
	uint16_t flags;
	bool counts_valid;
	char hex_ddm[UX3326S_REG_DDM_LEN * 2U + 1U];
	char s_temp[32], s_vcc[32], s_bias[32], s_tx[32], s_rx[32];
	size_t pos = 0U;
	size_t i;
	int w;

	if (!st || !out || out_sz < 128U)
		return -EINVAL;

	out[0] = '\0';
	hex_ddm[0] = '\0';
	if (st->bosa.has_raw_ddm) {
		for (i = 0U; i < UX3326S_REG_DDM_LEN; i++)
			snprintf(hex_ddm + i * 2U, 3U, "%02x",
				 (unsigned int)st->bosa.raw_ddm[i]);
	}

	format_ddm_double_or_null(st->bosa.valid_ddm, st->bosa.temp_c, 2,
				  s_temp, sizeof(s_temp));
	format_ddm_double_or_null(st->bosa.valid_ddm, st->bosa.vcc_v, 4,
				  s_vcc, sizeof(s_vcc));
	format_ddm_double_or_null(st->bosa.valid_ddm, st->bosa.tx_bias_ma, 2,
				  s_bias, sizeof(s_bias));
	format_ddm_double_or_null(st->bosa.valid_ddm, st->bosa.tx_power_dbm, 2,
				  s_tx, sizeof(s_tx));
	format_ddm_double_or_null(st->bosa.valid_ddm, st->bosa.rx_power_dbm, 2,
				  s_rx, sizeof(s_rx));

	if (append_raw(out, out_sz, &pos, "{\"present\":") < 0 ||
	    append_raw(out, out_sz, &pos, st->present ? "true" : "false") < 0 ||
	    append_raw(out, out_sz, &pos, ",\"mode\":\"") < 0 ||
	    append_json_escaped(out, out_sz, &pos, st->mode) < 0 ||
	    append_raw(out, out_sz, &pos, "\",\"miniolt_phase\":\"") < 0 ||
	    append_json_escaped(out, out_sz, &pos, st->miniolt_phase) < 0)
		return -ENOSPC;

	flags = st->zx201.flags;
	counts_valid = st->present && st->onu_counts_valid && st->onu_online <= st->onu_total;
	if (counts_valid) {
		snprintf(online, sizeof(online), "%u", st->onu_online);
		snprintf(total, sizeof(total), "%u", st->onu_total);
	}
	if (st->zx201.chip_id)
		snprintf(chip_id, sizeof(chip_id), "\"0x%08x\"", st->zx201.chip_id);
	w = snprintf(num_buf, sizeof(num_buf),
		     "\",\"onu_counts_valid\":%s,\"onu_online\":%s,\"onu_total\":%s,\"zx279201\":{"
		     "\"present\":%s,\"ready\":%s,\"chip_id\":%s,\"tx_disable\":%s,"
		     "\"serdes_enabled\":%s,\"pll_locked\":%s,\"rx_los\":%s,\"cdr_locked\":%s,"
		     "\"urxr_init_done\":%s,\"udbr_init_done\":%s",
		     counts_valid ? "true" : "false", online, total,
		     st->zx201.present ? "true" : "false",
		     fttr_json_flag(flags & ZTE_FTTR_READY_VALID, st->zx201.ready), chip_id,
		     fttr_json_flag(flags & ZTE_FTTR_TX_VALID, st->zx201.tx_disable),
		     fttr_json_flag(flags & ZTE_FTTR_SERDES_VALID, flags & ZTE_FTTR_ENABLED),
		     fttr_json_flag(flags & ZTE_FTTR_SERDES_VALID, flags & ZTE_FTTR_PLL_LOCKED),
		     fttr_json_flag(flags & ZTE_FTTR_SERDES_VALID, flags & ZTE_FTTR_RX_LOS),
		     fttr_json_flag(flags & ZTE_FTTR_SERDES_VALID, flags & ZTE_FTTR_CDR_LOCKED),
		     fttr_json_flag(flags & ZTE_FTTR_GPON_VALID, flags & ZTE_FTTR_URXR_DONE),
		     fttr_json_flag(flags & ZTE_FTTR_GPON_VALID, flags & ZTE_FTTR_UDBR_DONE));
	if (w < 0 || (size_t)w >= sizeof(num_buf) || append_raw(out, out_sz, &pos, num_buf) < 0)
		return -ENOSPC;

	if (flags & ZTE_FTTR_READY_VALID) {
		if (append_raw(out, out_sz, &pos, ",\"uid\":\"") < 0 ||
		    append_json_escaped(out, out_sz, &pos, st->zx201.uid) < 0)
			return -ENOSPC;
		w = snprintf(num_buf, sizeof(num_buf),
			     "\",\"miniolt_status\":\"0x%08x\",\"init_sta\":\"0x%08x\","
			     "\"optical_state\":\"0x%08x\",\"serdes_rst\":\"0x%08x\","
			     "\"pon_abs\":%s,\"bob_reset_n\":%s,"
			     "\"fttr_ctrl_en\":%s,\"pon_serdes_mode\":\"0x%08x\","
			     "\"serdes_pll\":\"0x%08x\",\"serdes_rxlos\":\"0x%08x\","
			     "\"die_temp_efuse\":\"0x%08x\",\"die_temp_raw\":\"0x%08x\"",
			     st->zx201.miniolt_status, st->zx201.init_sta,
			     st->zx201.optical_state, st->zx201.serdes_rst,
			     st->zx201.pon_abs ? "true" : "false",
			     st->zx201.bob_reset_n ? "true" : "false",
			     st->zx201.fttr_ctrl_en ? "true" : "false",
			     st->zx201.pon_serdes_mode, st->zx201.serdes_pll,
			     st->zx201.serdes_rxlos, st->zx201.die_temp_efuse,
			     st->zx201.die_temp_raw);
		if (w < 0 || (size_t)w >= sizeof(num_buf) || append_raw(out, out_sz, &pos, num_buf) < 0)
			return -ENOSPC;
	}

	w = snprintf(num_buf, sizeof(num_buf),
		     "},\"bosa\":{\"present\":%s,\"i2c_bus\":%d,\"i2c_addr\":\"0x%02x\",\"chip\":\"",
		     st->bosa.present ? "true" : "false",
		     st->bosa.i2c_bus, (unsigned int)st->bosa.i2c_addr);
	if (w < 0 || (size_t)w >= sizeof(num_buf) ||
	    append_raw(out, out_sz, &pos, num_buf) < 0 ||
	    append_json_escaped(out, out_sz, &pos, st->bosa.present ? st->bosa.chip : "") < 0 ||
	    append_raw(out, out_sz, &pos, "\",\"calibrated\":") < 0 ||
	    append_raw(out, out_sz, &pos, st->bosa.calibrated ? "true" : "false") < 0 ||
	    append_raw(out, out_sz, &pos, ",\"calib_status\":\"") < 0 ||
	    append_json_escaped(out, out_sz, &pos, st->bosa.calib_status) < 0 ||
	    append_raw(out, out_sz, &pos, "\",\"calib_partition\":\"") < 0 ||
	    append_json_escaped(out, out_sz, &pos, st->bosa.calib_part) < 0)
		return -ENOSPC;

	w = snprintf(num_buf, sizeof(num_buf),
		     "\",\"calib_bytes\":%u,\"valid_ddm\":%s,\"raw_ddm_hex\":\"%s\","
		     "\"temp_c\":%s,\"vcc_v\":%s,\"tx_bias_ma\":%s,"
		     "\"tx_power_dbm\":%s,\"rx_power_dbm\":%s}}",
		     st->bosa.calib_bytes,
		     st->bosa.valid_ddm ? "true" : "false",
		     hex_ddm, s_temp, s_vcc, s_bias, s_tx, s_rx);
	if (w < 0 || (size_t)w >= sizeof(num_buf) ||
	    append_raw(out, out_sz, &pos, num_buf) < 0)
		return -ENOSPC;

	return (int)pos;
}

/* ---------------------------------------------------------------------------
 * Opt-In Safe UX3326S Calibration (TXDisable=1 Mandatory Guardrail)
 * ------------------------------------------------------------------------- */

int zte_fttr_calibrate_from_file(const char *blob_path, int bus,
				 bool force, bool verify_readback,
				 struct zte_fttr_calib_result *res_out)
{
#ifndef __linux__
	(void)blob_path;
	(void)bus;
	(void)force;
	(void)verify_readback;
	(void)res_out;
	return -ENOSYS;
#else
	FILE *fp;
	uint8_t blob[ZTE_FTTR_CALIB_FILE_SIZE];
	uint8_t p81[UX3326S_LEN_PAGE81];
	uint8_t p82[UX3326S_LEN_PAGE82];
	uint8_t p83[UX3326S_LEN_PAGE83];
	uint8_t p84[UX3326S_LEN_PAGE84];
	uint8_t p85[UX3326S_LEN_PAGE85];
	uint8_t coeff[UX3326S_REG_CALIB_COEFF_LEN];
	uint8_t chip_id[UX3326S_CHIP_ID_LEN];
	uint8_t reg90 = 0U;
	struct zte_fttr_calib_result res;
	size_t nread;
	int fd;
	int rc;

	memset(&res, 0, sizeof(res));
	if (!blob_path || !*blob_path)
		return -EINVAL;

	/* 1. Read & verify 5744-byte factory blob + IEEE CRC32 LE */
	fp = fopen(blob_path, "rb");
	if (!fp)
		return -errno;
	nread = fread(blob, 1U, sizeof(blob), fp);
	if (nread != sizeof(blob) || fgetc(fp) != EOF) {
		fclose(fp);
		return -EINVAL;
	}
	fclose(fp);

	rc = ux3326s_validate_calib_blob(blob, sizeof(blob),
					 &res.crc_stored, &res.crc_computed);
	if (rc < 0)
		return rc;

	/* 2. LASER SAFETY GUARD: force ZX279201 tx_disable=1 before I2C writes */
	rc = assert_laser_tx_disable(NULL);
	if (rc < 0)
		return rc;

	/* 3. Pack LUT pages matching OEM UX3326S.ko bit-packing */
	if (ux3326s_pack_10bit(blob + UX3326S_OFF_PAGE81, p81, UX3326S_CNT_PAGE81) != UX3326S_LEN_PAGE81 ||
	    ux3326s_pack_10bit(blob + UX3326S_OFF_PAGE82, p82, UX3326S_CNT_PAGE82) != UX3326S_LEN_PAGE82 ||
	    ux3326s_pack_10bit(blob + UX3326S_OFF_PAGE83, p83, UX3326S_CNT_PAGE83) != UX3326S_LEN_PAGE83 ||
	    ux3326s_pack_10bit(blob + UX3326S_OFF_PAGE84, p84, UX3326S_CNT_PAGE84) != UX3326S_LEN_PAGE84 ||
	    ux3326s_pack_6bit(blob + UX3326S_OFF_PAGE85, p85, UX3326S_CNT_PAGE85) != UX3326S_LEN_PAGE85)
		return -EINVAL;

	/* 4. Open /dev/i2c-1 and check current calibration state */
	fd = i2c_open_bus((bus >= 0) ? bus : ZTE_FTTR_I2C_BUS_DEFAULT);
	if (fd < 0)
		return fd;

	if (!force) {
		rc = ux3326s_i2c_read_block(fd, ZTE_FTTR_UX3326S_ADDR,
					    UX3326S_REG_CALIB_COEFF_START,
					    coeff, sizeof(coeff));
		if (rc < 0)
			goto out_close;
		if (coeffs_are_calibrated(coeff)) {
			copy_str(res.chip_id, sizeof(res.chip_id), UX3326S_CHIP_ID_MAGIC);
			res.already_calibrated = true;
			write_calib_state_file(ZTE_FTTR_CALIB_STATE, &res);
			rc = 0;
			goto out_close;
		}
	}

	/* Optional clean POR pulse if fttr_ctrl_en is active; keep laser OFF. */
	try_bob_reset_if_enabled();
	rc = assert_laser_tx_disable(NULL);
	if (rc < 0)
		goto out_close;

	/* 5. Unlock UX3326S (0x7B..0x7E) & verify "UX3326S" @ Page 0x80 0xC4..0xCA */
	rc = ux3326s_i2c_write_seq(fd, ZTE_FTTR_UX3326S_ADDR, UX3326S_REG_PASSWD0,
				   ux3326s_unlock_seq, sizeof(ux3326s_unlock_seq),
				   1U, NULL);
	if (rc < 0)
		goto out_close;
	rc = ux3326s_select_page(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U);
	if (rc < 0)
		goto out_close;
	rc = ux3326s_i2c_read_block(fd, ZTE_FTTR_UX3326S_ADDR,
				    UX3326S_REG_P80_CHIP_ID,
				    chip_id, sizeof(chip_id));
	if (rc < 0)
		goto out_close;
	memcpy(res.chip_id, chip_id, sizeof(chip_id));
	res.chip_id[sizeof(chip_id)] = '\0';
	if (memcmp(chip_id, UX3326S_CHIP_ID_MAGIC, UX3326S_CHIP_ID_LEN) != 0) {
		rc = -ENODEV;
		goto out_close;
	}

	/* 6. Upload LUTs & tables in exact OEM load_A2_Table_to_UX3326S order */
	/* Page 0x81 (0x0A00, 105 B) */
	if ((rc = ux3326s_select_page(fd, ZTE_FTTR_UX3326S_ADDR, 0x81U)) < 0 ||
	    (rc = ux3326s_i2c_write_seq(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U,
					p81, sizeof(p81), 1U, &res.bytes_written)) < 0)
		goto out_close;
	if (verify_readback && (rc = ux3326s_verify_region(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U, p81, sizeof(p81))) < 0)
		goto out_close;
	if (verify_readback)
		res.pages_verified++;

	/* Page 0x82 (0x0B00, 105 B) */
	if ((rc = ux3326s_select_page(fd, ZTE_FTTR_UX3326S_ADDR, 0x82U)) < 0 ||
	    (rc = ux3326s_i2c_write_seq(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U,
					p82, sizeof(p82), 1U, &res.bytes_written)) < 0)
		goto out_close;
	if (verify_readback && (rc = ux3326s_verify_region(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U, p82, sizeof(p82))) < 0)
		goto out_close;
	if (verify_readback)
		res.pages_verified++;

	/* Page 0x83 (0x0D00, 53 B) */
	if ((rc = ux3326s_select_page(fd, ZTE_FTTR_UX3326S_ADDR, 0x83U)) < 0 ||
	    (rc = ux3326s_i2c_write_seq(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U,
					p83, sizeof(p83), 1U, &res.bytes_written)) < 0)
		goto out_close;
	if (verify_readback && (rc = ux3326s_verify_region(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U, p83, sizeof(p83))) < 0)
		goto out_close;
	if (verify_readback)
		res.pages_verified++;

	/* Page 0x84 (0x0C00, 53 B) */
	if ((rc = ux3326s_select_page(fd, ZTE_FTTR_UX3326S_ADDR, 0x84U)) < 0 ||
	    (rc = ux3326s_i2c_write_seq(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U,
					p84, sizeof(p84), 1U, &res.bytes_written)) < 0)
		goto out_close;
	if (verify_readback && (rc = ux3326s_verify_region(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U, p84, sizeof(p84))) < 0)
		goto out_close;
	if (verify_readback)
		res.pages_verified++;

	/* Page 0x85 (0x0F00, 32 B) */
	if ((rc = ux3326s_select_page(fd, ZTE_FTTR_UX3326S_ADDR, 0x85U)) < 0 ||
	    (rc = ux3326s_i2c_write_seq(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U,
					p85, sizeof(p85), 1U, &res.bytes_written)) < 0)
		goto out_close;
	if (verify_readback && (rc = ux3326s_verify_region(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U, p85, sizeof(p85))) < 0)
		goto out_close;
	if (verify_readback)
		res.pages_verified++;

	/* Page 0x80 (0x0200, 44 B -> 0x80..0xAB) */
	if ((rc = ux3326s_select_page(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U)) < 0 ||
	    (rc = ux3326s_i2c_write_seq(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U,
					blob + UX3326S_OFF_PAGE80,
					UX3326S_LEN_PAGE80, 1U,
					&res.bytes_written)) < 0)
		goto out_close;
	if (verify_readback &&
	    (rc = ux3326s_verify_region(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U,
					blob + UX3326S_OFF_PAGE80,
					UX3326S_LEN_PAGE80)) < 0)
		goto out_close;
	if (verify_readback)
		res.pages_verified++;

	/* Lower Page (0x7F=0x80, 0x0100, 108 B -> 0x00..0x6B) */
	if ((rc = ux3326s_select_page(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U)) < 0 ||
	    (rc = ux3326s_i2c_write_seq(fd, ZTE_FTTR_UX3326S_ADDR, 0x00U,
					blob + UX3326S_OFF_LOWER_A2,
					UX3326S_LEN_LOWER_A2, 1U,
					&res.bytes_written)) < 0)
		goto out_close;
	if (verify_readback &&
	    (rc = ux3326s_verify_region(fd, ZTE_FTTR_UX3326S_ADDR, 0x00U,
					blob + UX3326S_OFF_LOWER_A2,
					UX3326S_LEN_LOWER_A2)) < 0)
		goto out_close;
	if (verify_readback)
		res.pages_verified++;

	/* 7. Commit latch pulse (OEM init_UX3326S: Page 0x80 reg 0x90 bit 3) */
	if ((rc = ux3326s_select_page(fd, ZTE_FTTR_UX3326S_ADDR, 0x80U)) < 0 ||
	    (rc = ux3326s_i2c_read_block(fd, ZTE_FTTR_UX3326S_ADDR,
					 UX3326S_REG_P80_LATCH, &reg90, 1U)) < 0)
		goto out_close;
	sleep_ms(5U);
	if ((rc = ux3326s_i2c_write_byte(fd, ZTE_FTTR_UX3326S_ADDR,
					 UX3326S_REG_P80_LATCH,
					 (uint8_t)(reg90 | 0x08U), 5U)) < 0 ||
	    (rc = ux3326s_i2c_write_byte(fd, ZTE_FTTR_UX3326S_ADDR,
					 UX3326S_REG_P80_LATCH,
					 (uint8_t)(reg90 & (uint8_t)~0x08U), 5U)) < 0)
		goto out_close;

	/* Re-assert tx_disable=1 post-calibration (laser stays OFF until OLT start) */
	(void)assert_laser_tx_disable(NULL);
	write_calib_state_file(ZTE_FTTR_CALIB_STATE, &res);
	rc = 0;

out_close:
	close(fd);
	if (res_out)
		*res_out = res;
	return rc;
#endif
}

int zte_fttr_calibrate_auto_mtd3(int bus, bool force, bool verify_readback,
				 struct zte_fttr_calib_result *res_out)
{
#ifndef __linux__
	(void)bus;
	(void)force;
	(void)verify_readback;
	(void)res_out;
	return -ENOSYS;
#else
	static const char * const part_names[] = {
		"parameter tags", "parameter_tags", "tagparam", "usercfg"
	};
	static const char * const rel_names[] = {
		"bob_ux3326s.bin", "BOB_UX3326S.bin",
		"bob/bob_ux3326s.bin", "bobdefault_ux3326s.bin"
	};
	FILE *fp;
	char line[256];
	int last_err = -ENOENT;

	fp = fopen("/proc/mtd", "r");
	if (fp) {
		while (fgets(line, sizeof(line), fp)) {
			char *q1 = strchr(line, '"');
			char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
			char *colon = strchr(line, ':');
			bool match = false;
			unsigned int mtd_num;
			char blk_dev[64], mnt_dir[128], cand[256];

			if (!q1 || !q2 || !colon || strncmp(line, "mtd", 3) != 0)
				continue;
			*q2 = '\0';
			for (size_t i = 0; i < sizeof(part_names) / sizeof(part_names[0]); i++) {
				if (!strcmp(q1 + 1, part_names[i])) {
					match = true;
					break;
				}
			}
			if (!match)
				continue;
			if (sscanf(line, "mtd%u:", &mtd_num) != 1)
				continue;

			snprintf(blk_dev, sizeof(blk_dev), "/dev/mtdblock%u", mtd_num);
			snprintf(mnt_dir, sizeof(mnt_dir), "/tmp/.zte-fttr-mtd-%ld-%u",
				 (long)getpid(), mtd_num);
			(void)mkdir(mnt_dir, 0700);
			if (mount(blk_dev, mnt_dir, "jffs2", MS_RDONLY, NULL) != 0) {
				last_err = -errno;
				(void)rmdir(mnt_dir);
				continue;
			}
			for (size_t j = 0; j < sizeof(rel_names) / sizeof(rel_names[0]); j++) {
				struct stat sb;

				snprintf(cand, sizeof(cand), "%s/%s", mnt_dir, rel_names[j]);
				if (stat(cand, &sb) == 0 && S_ISREG(sb.st_mode) &&
				    (size_t)sb.st_size == ZTE_FTTR_CALIB_FILE_SIZE) {
					int rc = zte_fttr_calibrate_from_file(cand, bus, force,
									      verify_readback,
									      res_out);
					(void)umount(mnt_dir);
					(void)rmdir(mnt_dir);
					fclose(fp);
					return rc;
				}
			}
			(void)umount(mnt_dir);
			(void)rmdir(mnt_dir);
		}
		fclose(fp);
	}

	if (access("/etc/bob_ux3326s.bin", R_OK) == 0)
		return zte_fttr_calibrate_from_file("/etc/bob_ux3326s.bin", bus, force,
						    verify_readback, res_out);
	return last_err;
#endif
}

/* ---------------------------------------------------------------------------
 * Standalone CLI & Host Self-Test Harness (-DUX3326S_FTTR_STANDALONE)
 * ------------------------------------------------------------------------- */
#ifdef UX3326S_FTTR_STANDALONE

static int run_self_test(void)
{
	/* 1. IEEE 802.3 CRC32 standard test vector */
	static const uint8_t vec[] = "123456789";
	uint32_t crc = ux3326s_crc32_ieee(vec, 9U);

	if (crc != 0xcbf43926U) {
		fprintf(stderr, "FAIL: CRC32 vector got 0x%08x expected 0xcbf43926\n", crc);
		return 1;
	}

	/* 2. Synthetic 5744-byte calibration blob CRC validation + tamper rejection */
	{
		uint8_t blob[ZTE_FTTR_CALIB_FILE_SIZE];
		uint32_t stored = 0U, calc = 0U;
		size_t i;

		for (i = 0U; i < ZTE_FTTR_CALIB_PAYLOAD_SIZE; i++)
			blob[i] = (uint8_t)((i * 37U + 13U) & 0xffU);
		calc = ux3326s_crc32_ieee(blob, ZTE_FTTR_CALIB_PAYLOAD_SIZE);
		blob[5740] = (uint8_t)(calc & 0xffU);
		blob[5741] = (uint8_t)((calc >> 8) & 0xffU);
		blob[5742] = (uint8_t)((calc >> 16) & 0xffU);
		blob[5743] = (uint8_t)((calc >> 24) & 0xffU);

		if (ux3326s_validate_calib_blob(blob, sizeof(blob), &stored, &calc) != 0 ||
		    stored != calc) {
			fprintf(stderr, "FAIL: valid 5744B blob rejected\n");
			return 1;
		}
		blob[100] ^= 0x01U;
		if (ux3326s_validate_calib_blob(blob, sizeof(blob), &stored, &calc) != -EBADMSG) {
			fprintf(stderr, "FAIL: corrupted blob not rejected\n");
			return 1;
		}
	}

	/* 3. 10-bit packing bit-exact verification (42 -> 53B, 84 -> 105B) */
	{
		uint8_t src[84U * 2U];
		uint8_t dst105[UX3326S_LEN_PAGE81];
		uint8_t dst53[UX3326S_LEN_PAGE83];
		size_t i;

		for (i = 0U; i < 84U; i++) {
			uint16_t v = (uint16_t)((i * 11U + 0x155U) & 0x3ffU);
			src[2U * i] = (uint8_t)(v >> 8);
			src[2U * i + 1U] = (uint8_t)(v & 0xffU);
		}
		if (ux3326s_pack_10bit(src, dst105, 84U) != 105U) {
			fprintf(stderr, "FAIL: 84x10b output length != 105\n");
			return 1;
		}
		if (ux3326s_pack_10bit(src, dst53, 42U) != 53U || (dst53[52] & 0x0fU) != 0U) {
			fprintf(stderr, "FAIL: 42x10b output length/padding wrong\n");
			return 1;
		}
		/* Unpack all 84 10-bit values and verify exact round-trip */
		for (i = 0U; i < 84U; i++) {
			size_t bitpos = i * 10U;
			uint32_t got = 0U;
			unsigned int b;
			uint32_t expected = (uint32_t)((i * 11U + 0x155U) & 0x3ffU);

			for (b = 0U; b < 10U; b++) {
				size_t bp = bitpos + b;
				uint8_t bit = (dst105[bp / 8U] >> (7U - (bp % 8U))) & 1U;
				got = (got << 1) | bit;
			}
			if (got != expected) {
				fprintf(stderr, "FAIL: 10b round-trip mismatch at %zu\n", i);
				return 1;
			}
		}
	}

	/* 4. 6-bit packing bit-exact verification (42 -> 32B) */
	{
		uint8_t src[42U * 2U];
		uint8_t dst32[UX3326S_LEN_PAGE85];
		size_t i;

		for (i = 0U; i < 42U; i++) {
			src[2U * i] = 0xAAU; /* high byte ignored per OEM filedata_to_reg6bit */
			src[2U * i + 1U] = (uint8_t)((i * 5U + 3U) & 0x3fU);
		}
		if (ux3326s_pack_6bit(src, dst32, 42U) != 32U || (dst32[31] & 0x0fU) != 0U) {
			fprintf(stderr, "FAIL: 42x6b output length/padding wrong\n");
			return 1;
		}
		for (i = 0U; i < 42U; i++) {
			size_t bitpos = i * 6U;
			uint32_t got = 0U;
			unsigned int b;
			uint32_t expected = (uint32_t)((i * 5U + 3U) & 0x3fU);

			for (b = 0U; b < 6U; b++) {
				size_t bp = bitpos + b;
				uint8_t bit = (dst32[bp / 8U] >> (7U - (bp % 8U))) & 1U;
				got = (got << 1) | bit;
			}
			if (got != expected) {
				fprintf(stderr, "FAIL: 6b round-trip mismatch at %zu\n", i);
				return 1;
			}
		}
	}

	/* 5. DDM decoding: uncalibrated guard vs calibrated SFF-8472 scaling */
	{
		/* Observed live POR readback from G100S-17N3 i2c-1 0x60 0x6D..0x76 */
		static const uint8_t por_raw[10] = {
			0x47U, 0xc0U, 0x89U, 0x40U, 0x00U, 0x40U, 0x00U, 0x08U, 0x02U, 0x00U
		};
		/* Calibrated sample: +40.50C, 3.3000V, 12.50mA, +3.01dBm (2.0mW), -20.00dBm (0.01mW) */
		static const uint8_t cal_raw[10] = {
			0x28U, 0x80U, 0x80U, 0xe8U, 0x18U, 0x6aU, 0x4eU, 0x20U, 0x00U, 0x64U
		};
		struct zte_fttr_ux3326s_state bosa;

		memset(&bosa, 0, sizeof(bosa));
		if (ux3326s_decode_ddm(por_raw, false, &bosa) || bosa.valid_ddm) {
			fprintf(stderr, "FAIL: uncalibrated POR DDM must remain invalid\n");
			return 1;
		}
		if (!ux3326s_decode_ddm(cal_raw, true, &bosa) || !bosa.valid_ddm ||
		    fabs(bosa.temp_c - 40.50) > 0.01 ||
		    fabs(bosa.vcc_v - 3.3000) > 0.0005 ||
		    fabs(bosa.tx_bias_ma - 12.50) > 0.01 ||
		    fabs(bosa.tx_power_dbm - 3.0103) > 0.01 ||
		    fabs(bosa.rx_power_dbm - (-20.00)) > 0.01) {
			fprintf(stderr, "FAIL: calibrated DDM scaling mismatch\n");
			return 1;
		}
	}

	/* 6. Sysfs parser + JSON serialization round-trip */
	{
		const char *mock_path = "/tmp/zx279201_fttr_selftest.txt";
		FILE *fp = fopen(mock_path, "w");
		struct zte_fttr_status st;
		char json[2048];
		int n;

		if (!fp) {
			fprintf(stderr, "FAIL: cannot write mock sysfs file\n");
			return 1;
		}
		fputs("ready=1 chip_id=0x201d0000 uid=00112233445566778899aabb\n"
		      "miniolt_status=0x00000001 init_sta=0x00000007 optical_state=0x00000002 serdes_rst=0x00000000\n"
		      "pon_abs=0 bob_reset_n=1 gpio_dir_out=0x00040040 gpio_in=0x00000040\n"
		      "tx_disable=1 tx_disable_reg=0x00000001 fttr_ctrl_en=0\n"
		      "pon_serdes_mode=0x00000000 serdes_pll=0x00000000 serdes_rxlos=0x00000001\n"
		      "die_temp_efuse=0x00000123 die_temp_ctrl=0x00000000 die_temp_cal=0x00000000 die_temp_raw=0x00000456\n",
		      fp);
		fclose(fp);

		memset(&st, 0, sizeof(st));
		copy_str(st.mode, sizeof(st.mode), "gpon_sym_2g5");
		copy_str(st.miniolt_phase, sizeof(st.miniolt_phase), "telemetry_only");
		if (!zte_fttr_parse_sysfs_file(mock_path, &st.zx201)) {
			remove(mock_path);
			fprintf(stderr, "FAIL: mock sysfs parse failed\n");
			return 1;
		}
		remove(mock_path);

		if (!st.zx201.present || !st.zx201.ready ||
		    st.zx201.chip_id != 0x201d0000U || !st.zx201.tx_disable ||
		    st.zx201.pon_abs || !st.zx201.bob_reset_n ||
		    st.zx201.die_temp_raw != 0x456U) {
			fprintf(stderr, "FAIL: parsed sysfs fields mismatch\n");
			return 1;
		}

		st.present = true;
		st.bosa.present = true;
		st.bosa.i2c_bus = 1;
		st.bosa.i2c_addr = 0x60U;
		copy_str(st.bosa.chip, sizeof(st.bosa.chip), UX3326S_CHIP_ID_MAGIC);
		copy_str(st.bosa.calib_status, sizeof(st.bosa.calib_status), "uncalibrated");
		copy_str(st.bosa.calib_part, sizeof(st.bosa.calib_part), "mtd3:parameter tags");
		{
			static const uint8_t por_raw[10] = {
				0x47U, 0xc0U, 0x89U, 0x40U, 0x00U, 0x40U, 0x00U, 0x08U, 0x02U, 0x00U
			};
			ux3326s_decode_ddm(por_raw, false, &st.bosa);
		}

		n = zte_fttr_format_json(&st, json, sizeof(json));
		if (n <= 0 || !strstr(json, "\"chip_id\":\"0x201d0000\"") ||
		    !strstr(json, "\"temp_c\":null") ||
		    !strstr(json, "\"raw_ddm_hex\":\"47c08940004000080200\"")) {
			fprintf(stderr, "FAIL: JSON serialization mismatch: %s\n", json);
			return 1;
		}
		printf("%s\n", json);
	}

	return 0;
}

int main(int argc, char **argv)
{
	if (argc >= 2 && !strcmp(argv[1], "--self-test"))
		return run_self_test();

	if (argc >= 2 && !strcmp(argv[1], "status-json")) {
		struct zte_fttr_status st;
		char json[2048];

		zte_fttr_collect_status(-1, NULL, &st);
		if (zte_fttr_format_json(&st, json, sizeof(json)) < 0)
			return 1;
		printf("%s\n", json);
		return 0;
	}

	if (argc >= 3 && !strcmp(argv[1], "calibrate")) {
		const char *blob_path = argv[2];
		int bus = ZTE_FTTR_I2C_BUS_DEFAULT;
		bool force = false;
		bool verify = true;
		struct zte_fttr_calib_result res;
		int i;
		int rc;

		for (i = 3; i < argc; i++) {
			if (!strcmp(argv[i], "--force")) {
				force = true;
			} else if (!strcmp(argv[i], "--no-verify")) {
				verify = false;
			} else if (!strcmp(argv[i], "--bus") && i + 1 < argc) {
				bus = atoi(argv[++i]);
			}
		}
		rc = zte_fttr_calibrate_from_file(blob_path, bus, force, verify, &res);
		if (rc < 0) {
			fprintf(stderr, "calibrate failed: %s (%d)\n", strerror(-rc), rc);
			return 1;
		}
		printf("{\"ok\":true,\"chip\":\"%s\",\"already_calibrated\":%s,"
		       "\"bytes_written\":%u,\"pages_verified\":%u,\"crc32\":\"0x%08x\"}\n",
		       res.chip_id,
		       res.already_calibrated ? "true" : "false",
		       res.bytes_written, res.pages_verified, res.crc_computed);
		return 0;
	}

	fprintf(stderr,
		"Usage: ux3326s-fttr <--self-test | status-json | calibrate <bob_ux3326s.bin> [--bus N] [--force] [--no-verify]>\n");
	return 2;
}
#endif /* UX3326S_FTTR_STANDALONE */
