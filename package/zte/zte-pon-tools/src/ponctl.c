/* SPDX-License-Identifier: GPL-2.0-only */
#include "zte_pond.h"
#include "zte_epon_fec.h"
#include "ux3326s_fttr.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/i2c-dev.h>
#include <linux/i2c.h>
#include <net/if.h>
#include <net/if_arp.h>
#endif

struct pon_sysfs_extra {
	uint64_t irq_cnt;
	uint32_t sn_burst_tx_cnt;
	uint32_t key_ctrl_rx;
	uint32_t key_report_tx;
	char xgmac_sn_reg[24];
	char last_ploam_id[16];
	char serdes_sequence[32];
	char init_stage[24];
	bool regid_set;
};

struct pon_optical_telemetry {
	char i2c_bus[16];
	char chip[16];
	char calib_status[24];
	char calib_part[16];
	uint32_t calib_bytes;
	bool calib_busy;
	char a2_status[16];
	char a2_page[16];
	char apd_lut_head[32];
	bool valid_ddm;
	double temp_c;
	double vcc_v;
	double tx_bias_ma;
	double tx_power_dbm;
	double rx_power_dbm;
};

struct pon_netdev_stat {
	char name[24];
	char mac[24];
	bool present;
	char operstate[16];
	int carrier;
	uint64_t rx_packets;
	uint64_t rx_bytes;
	uint64_t tx_packets;
	uint64_t tx_bytes;
};

static bool read_first_line(const char *path, char *out, size_t out_sz)
{
	FILE *fp;
	size_t n;

	if (out && out_sz)
		out[0] = '\0';
	fp = fopen(path, "r");
	if (!fp)
		return false;
	if (!fgets(out, (int)out_sz, fp)) {
		fclose(fp);
		return false;
	}
	fclose(fp);
	n = strlen(out);
	while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' '))
		out[--n] = '\0';
	return true;
}

static uint64_t read_u64_file(const char *path)
{
	char buf[48];

	if (!read_first_line(path, buf, sizeof(buf)))
		return 0;
	return (uint64_t)strtoull(buf, NULL, 10);
}

static void read_netdev_stat(const char *ifname, struct pon_netdev_stat *st)
{
	char path[160], tmp[32];
	struct stat sb;

	memset(st, 0, sizeof(*st));
	snprintf(st->name, sizeof(st->name), "%s", ifname);
	snprintf(path, sizeof(path), "/sys/class/net/%s", ifname);
	if (stat(path, &sb) != 0)
		return;

	st->present = true;
	snprintf(path, sizeof(path), "/sys/class/net/%s/address", ifname);
	(void)read_first_line(path, st->mac, sizeof(st->mac));

	snprintf(path, sizeof(path), "/sys/class/net/%s/operstate", ifname);
	if (!read_first_line(path, st->operstate, sizeof(st->operstate)))
		snprintf(st->operstate, sizeof(st->operstate), "unknown");

	snprintf(path, sizeof(path), "/sys/class/net/%s/carrier", ifname);
	if (read_first_line(path, tmp, sizeof(tmp)))
		st->carrier = atoi(tmp);

	snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_packets", ifname);
	st->rx_packets = read_u64_file(path);
	snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_bytes", ifname);
	st->rx_bytes = read_u64_file(path);
	snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/tx_packets", ifname);
	st->tx_packets = read_u64_file(path);
	snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/tx_bytes", ifname);
	st->tx_bytes = read_u64_file(path);
}

static size_t collect_pon_vlan_stats(const char *base_dev,
				     struct pon_netdev_stat *out, size_t cap)
{
	DIR *dir;
	struct dirent *de;
	char prefix[24];
	size_t plen, n = 0;

	snprintf(prefix, sizeof(prefix), "%s.", base_dev);
	plen = strlen(prefix);
	dir = opendir("/sys/class/net");
	if (!dir)
		return 0;

	while ((de = readdir(dir)) != NULL && n < cap) {
		if (strncmp(de->d_name, prefix, plen) == 0 &&
		    isdigit((unsigned char)de->d_name[plen])) {
			read_netdev_stat(de->d_name, &out[n++]);
		}
	}
	closedir(dir);
	return n;
}

static void load_sysfs_extra(const char *netdev, struct pon_sysfs_extra *ex)
{
	char path[160], line[256];
	FILE *fp;

	memset(ex, 0, sizeof(*ex));
	snprintf(ex->init_stage, sizeof(ex->init_stage), "ready");
	snprintf(ex->serdes_sequence, sizeof(ex->serdes_sequence), "native");

	snprintf(path, sizeof(path), "/sys/class/net/%s/device/pon_status", netdev);
	fp = fopen(path, "r");
	if (!fp)
		fp = fopen("/sys/kernel/debug/zx279133_pon/status", "r");
	if (!fp)
		return;

	while (fgets(line, sizeof(line), fp)) {
		char *eq = strchr(line, '=');
		size_t vlen;

		if (!eq)
			continue;
		*eq++ = '\0';
		vlen = strlen(eq);
		while (vlen > 0 && (eq[vlen - 1] == '\n' || eq[vlen - 1] == '\r'))
			eq[--vlen] = '\0';

		if (!strcmp(line, "irq_cnt"))
			ex->irq_cnt = (uint64_t)strtoull(eq, NULL, 0);
		else if (!strcmp(line, "sn_burst_tx_cnt"))
			ex->sn_burst_tx_cnt = (uint32_t)strtoul(eq, NULL, 0);
		else if (!strcmp(line, "key_ctrl_rx"))
			ex->key_ctrl_rx = (uint32_t)strtoul(eq, NULL, 0);
		else if (!strcmp(line, "key_report_tx"))
			ex->key_report_tx = (uint32_t)strtoul(eq, NULL, 0);
		else if (!strcmp(line, "xgmac_sn_reg"))
			snprintf(ex->xgmac_sn_reg, sizeof(ex->xgmac_sn_reg), "%s", eq);
		else if (!strcmp(line, "last_ploam_id"))
			snprintf(ex->last_ploam_id, sizeof(ex->last_ploam_id), "%s", eq);
		else if (!strcmp(line, "serdes_sequence"))
			snprintf(ex->serdes_sequence, sizeof(ex->serdes_sequence), "%s", eq);
		else if (!strcmp(line, "init_stage"))
			snprintf(ex->init_stage, sizeof(ex->init_stage), "%s", eq);
		else if (!strcmp(line, "regid_set"))
			ex->regid_set = strcmp(eq, "1") == 0;
	}
	fclose(fp);
}

#ifdef __linux__
static int i2c_reg_read(int fd, uint8_t addr, uint8_t reg, uint8_t *out, uint16_t len)
{
	struct i2c_msg msgs[2];
	struct i2c_rdwr_ioctl_data rdwr;

	msgs[0].addr = addr;
	msgs[0].flags = 0;
	msgs[0].len = 1;
	msgs[0].buf = &reg;

	msgs[1].addr = addr;
	msgs[1].flags = I2C_M_RD;
	msgs[1].len = len;
	msgs[1].buf = out;

	rdwr.msgs = msgs;
	rdwr.nmsgs = 2;
	return ioctl(fd, I2C_RDWR, &rdwr) < 0 ? -errno : 0;
}

static double mw_to_dbm(double mw)
{
	if (mw <= 0.0001)
		return -40.0;
	return 10.0 * log10(mw);
}
#endif

static void read_optical_telemetry(int bus_override, struct pon_optical_telemetry *opt)
{
	char mtd_dev[64], mtd_idx[32], line[256];
	FILE *fp;
	int bus = -1;

	memset(opt, 0, sizeof(*opt));
	snprintf(opt->chip, sizeof(opt->chip), "GN28L96/97");
	snprintf(opt->i2c_bus, sizeof(opt->i2c_bus), "unavailable");
	snprintf(opt->a2_status, sizeof(opt->a2_status), "unavailable");
	snprintf(opt->a2_page, sizeof(opt->a2_page), "unavailable");
	snprintf(opt->apd_lut_head, sizeof(opt->apd_lut_head), "readonly");
	opt->calib_bytes = 0U;

	if (zte_find_mtd_dev("GN25L95_datas", mtd_dev, sizeof(mtd_dev),
			     mtd_idx, sizeof(mtd_idx)) == 0 ||
	    zte_find_mtd_dev("GN25L95-datas", mtd_dev, sizeof(mtd_dev),
			     mtd_idx, sizeof(mtd_idx)) == 0 ||
	    zte_find_mtd_dev("parameter tags", mtd_dev, sizeof(mtd_dev),
			     mtd_idx, sizeof(mtd_idx)) == 0 ||
	    zte_find_mtd_dev("usercfg", mtd_dev, sizeof(mtd_dev),
			     mtd_idx, sizeof(mtd_idx)) == 0) {
		snprintf(opt->calib_part, sizeof(opt->calib_part), "%.15s", mtd_idx);
		snprintf(opt->calib_status, sizeof(opt->calib_status), "partition_present");
	} else {
		snprintf(opt->calib_part, sizeof(opt->calib_part), "missing");
		snprintf(opt->calib_status, sizeof(opt->calib_status), "missing");
	}

	fp = fopen(ZTE_PON_CALIB_STATE, "r");
	if (fp) {
		while (fgets(line, sizeof(line), fp)) {
			char *eq = strchr(line, '=');
			size_t vlen;

			if (!eq)
				continue;
			*eq++ = '\0';
			vlen = strlen(eq);
			while (vlen > 0 && (eq[vlen - 1] == '\n' || eq[vlen - 1] == '\r'))
				eq[--vlen] = '\0';
			if (!strcmp(line, "calib_status") && *eq)
				snprintf(opt->calib_status, sizeof(opt->calib_status), "%s", eq);
			else if (!strcmp(line, "calib_part") && *eq)
				snprintf(opt->calib_part, sizeof(opt->calib_part), "%.15s", eq);
			else if (!strcmp(line, "calib_bytes") && *eq)
				opt->calib_bytes = (uint32_t)strtoul(eq, NULL, 10);
			else if ((!strcmp(line, "apd_lut_head") || !strcmp(line, "bosa_apd_lut_c0")) && *eq)
				snprintf(opt->apd_lut_head, sizeof(opt->apd_lut_head), "%s", eq);
			else if ((!strcmp(line, "calib_chip") || !strcmp(line, "chip")) && *eq)
				snprintf(opt->chip, sizeof(opt->chip), "%s", eq);
		}
		fclose(fp);
	}

	opt->calib_busy = zte_is_calib_lock_active();
	if (bus_override >= 0) {
		char dev_chk[32];
		struct stat sb;

		snprintf(dev_chk, sizeof(dev_chk), "/dev/i2c-%d", bus_override);
		if (stat(dev_chk, &sb) == 0)
			bus = bus_override;
	}
	if (bus < 0)
		bus = zte_find_pon_i2c_bus();
	if (bus < 0)
		return;
	snprintf(opt->i2c_bus, sizeof(opt->i2c_bus), "%d", bus);
	if (opt->calib_busy)
		return;

#ifdef __linux__
	{
		char dev[32];
		uint8_t page = 0, a2[10] = { 0 };
		int fd = -1;
		bool all_zero = true;
		int i;

		snprintf(dev, sizeof(dev), "/dev/i2c-%d", bus);
		fd = open(dev, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			return;

		if (i2c_reg_read(fd, 0x51U, 0x7fU, &page, 1U) == 0)
			snprintf(opt->a2_page, sizeof(opt->a2_page), "0x%02x", page);

		if (i2c_reg_read(fd, 0x51U, 0x60U, a2, 10U) == 0) {
			for (i = 0; i < 10; i++) {
				if (a2[i] != 0U) {
					all_zero = false;
					break;
				}
			}
			if (all_zero) {
				snprintf(opt->a2_status, sizeof(opt->a2_status), "all-zero");
			} else {
				int16_t temp_raw = (int16_t)(((uint16_t)a2[0] << 8) | a2[1]);
				uint16_t vcc_raw = (uint16_t)(((uint16_t)a2[2] << 8) | a2[3]);
				uint16_t bias_raw = (uint16_t)(((uint16_t)a2[4] << 8) | a2[5]);
				uint16_t tx_raw = (uint16_t)(((uint16_t)a2[6] << 8) | a2[7]);
				uint16_t rx_raw = (uint16_t)(((uint16_t)a2[8] << 8) | a2[9]);

				snprintf(opt->a2_status, sizeof(opt->a2_status), "raw");
				opt->valid_ddm = true;
				opt->temp_c = (double)temp_raw / 256.0;
				opt->vcc_v = (double)vcc_raw * 0.0001;
				opt->tx_bias_ma = (double)bias_raw * 0.002;
				opt->tx_power_dbm = mw_to_dbm((double)tx_raw * 0.0001);
				opt->rx_power_dbm = mw_to_dbm((double)rx_raw * 0.0001);
			}
		}
		close(fd);
	}
#endif
}

static bool query_pond_ipc(const char *sock_path, const char *cmd,
			   struct zte_strbuf *out)
{
	struct sockaddr_un sun;
	char buf[2048];
	int fd;
	ssize_t n;

	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
	bool read_err = false;
	char open_ch, close_ch;

	if (out->buf) {
		out->len = 0;
		out->buf[0] = '\0';
	}

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		return false;

	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	snprintf(sun.sun_path, sizeof(sun.sun_path), "%s",
		 sock_path ? sock_path : ZTE_PON_SOCK_PATH);
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
		close(fd);
		return false;
	}
	if (write(fd, cmd, strlen(cmd)) < 0) {
		close(fd);
		return false;
	}
	while ((n = read(fd, buf, sizeof(buf) - 1U)) > 0) {
		buf[n] = '\0';
		sb_puts(out, buf);
	}
	if (n < 0 || out->oom)
		read_err = true;
	close(fd);
	while (out->len > 0 &&
	       (out->buf[out->len - 1] == '\n' || out->buf[out->len - 1] == '\r' ||
		out->buf[out->len - 1] == ' ' || out->buf[out->len - 1] == '\t')) {
		out->buf[--out->len] = '\0';
	}
	if (read_err || out->len < 2U) {
		if (out->buf) {
			out->len = 0;
			out->buf[0] = '\0';
		}
		return false;
	}
	open_ch = out->buf[0];
	close_ch = out->buf[out->len - 1];
	if (!((open_ch == '{' && close_ch == '}') || (open_ch == '[' && close_ch == ']'))) {
		out->len = 0;
		out->buf[0] = '\0';
		return false;
	}
	return true;
}

static void append_netdev_json(struct zte_strbuf *sb,
			       const struct pon_netdev_stat *st,
			       bool include_name)
{
	sb_puts(sb, "{");
	if (include_name) {
		sb_puts(sb, "\"name\":");
		sb_put_json_str(sb, st->name);
		sb_puts(sb, ",");
	}
	if (st->mac[0]) {
		sb_puts(sb, "\"mac\":");
		sb_put_json_str(sb, st->mac);
		sb_puts(sb, ",");
	}
	sb_appendf(sb, "\"present\":%s,\"operstate\":",
		   st->present ? "true" : "false");
	sb_put_json_str(sb, st->operstate[0] ? st->operstate : "down");
	sb_appendf(sb,
		   ",\"carrier\":%d,\"rx_packets\":%llu,\"rx_bytes\":%llu,"
		   "\"tx_packets\":%llu,\"tx_bytes\":%llu}",
		   st->carrier,
		   (unsigned long long)st->rx_packets,
		   (unsigned long long)st->rx_bytes,
		   (unsigned long long)st->tx_packets,
		   (unsigned long long)st->tx_bytes);
}

static int open_pon_rdonly(const char *dev_path, struct zte_pon_info *info_out)
{
	int fd = open(dev_path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return -errno;
	if (info_out) {
		memset(info_out, 0, sizeof(*info_out));
		if (ioctl(fd, ZTE_PON_IOC_GET_INFO, info_out) < 0) {
			int err = -errno;

			close(fd);
			return err;
		}
	}
	return fd;
}

static const char *l2br_vlan_act_str(uint8_t act)
{
	switch (act) {
	case ZTE_PON_VLAN_TRANSLATE:
		return "translate";
	case ZTE_PON_VLAN_PUSH_ANI:
		return "push_ani";
	default:
		return "pass";
	}
}

static void format_lan_ports_mask(uint8_t port_mask, uint8_t tag_mask,
				  uint16_t lan_vid, bool vlan_filtered,
				  char *out, size_t out_sz)
{
	size_t off = 0;
	int p;

	if (!out_sz)
		return;
	out[0] = '\0';
	for (p = 1; p <= 6; p++) {
		uint8_t bit = (uint8_t)(1U << p);
		int n;

		if (!(port_mask & bit))
			continue;
		if (tag_mask & bit) {
			n = snprintf(out + off, out_sz - off,
				     vlan_filtered ? "%slan%d:t(%u)" : "%slan%d.%u",
				     off ? "," : "", p, (unsigned int)lan_vid);
		} else {
			n = snprintf(out + off, out_sz - off, "%slan%d",
				     off ? "," : "", p);
		}
		if (n < 0 || (size_t)n >= out_sz - off)
			break;
		off += (size_t)n;
	}
	if (!out[0])
		snprintf(out, out_sz, "-");
}

static bool read_l2br_status(const char *dev_path,
			     struct zte_pon_l2br_status *out)
{
	int fd;
	bool ok;

	memset(out, 0, sizeof(*out));
	fd = open(dev_path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	ok = (ioctl(fd, ZTE_PON_IOC_GET_L2BR, out) == 0);
	close(fd);
	return ok;
}

static void append_l2br_json(struct zte_strbuf *sb,
			     const struct zte_pon_l2br_status *l2,
			     bool supported)
{
	unsigned int k, first = 1;
	uint32_t sdet_in = l2->sdet_pon_in_ok & 0xffffU;
	uint32_t sdet_ok = (l2->sdet_pon_in_ok >> 16) & 0xffffU;
	uint32_t sdet_eop = l2->sdet_pon_eop_out & 0xffffU;
	uint32_t sdet_out = (l2->sdet_pon_eop_out >> 16) & 0xffffU;

	sb_appendf(sb,
		   "{\"supported\":%s,\"version\":%u,\"ppu_armed\":%s,"
		   "\"vid_key_active\":%s,\"active_wan_port\":%u,"
		   "\"active_count\":%u,\"fdb_cache_used\":%u,"
		   "\"fdb_hw_programmed\":%u,\"pon_sta_tx_pkts\":%u,"
		   "\"pon_sta_rx_pkts\":%u,\"sdet_rx_in\":%u,\"sdet_rx_ok\":%u,"
		   "\"sdet_rx_eop\":%u,\"sdet_rx_out\":%u,\"slots\":[",
		   supported ? "true" : "false",
		   (unsigned int)l2->version,
		   l2->ppu_armed ? "true" : "false",
		   l2->vid_key_active ? "true" : "false",
		   (unsigned int)l2->active_wan_port,
		   (unsigned int)l2->active_count,
		   (unsigned int)l2->fdb_cache_used,
		   (unsigned int)l2->fdb_hw_programmed,
		   (unsigned int)l2->pon_sta_tx_pkts,
		   (unsigned int)l2->pon_sta_rx_pkts,
		   (unsigned int)sdet_in, (unsigned int)sdet_ok,
		   (unsigned int)sdet_eop, (unsigned int)sdet_out);
	for (k = 0; k < ZTE_PON_MAX_L2BR_SLOTS; k++) {
		const struct zte_pon_l2br_slot_info *s = &l2->slots[k];
		char lan_str[64];

		if (!s->active)
			continue;
		if (l2->version >= 2U && s->lan_ports[0]) {
			snprintf(lan_str, sizeof(lan_str), "%.63s", s->lan_ports);
		} else {
			format_lan_ports_mask(s->lan_port_mask, s->lan_tag_mask,
					      s->lan_vid, s->vlan_filtered != 0U,
					      lan_str, sizeof(lan_str));
		}
		if (!first)
			sb_puts(sb, ",");
		first = 0;
		sb_appendf(sb, "{\"slot\":%u,\"bridge\":", k);
		sb_put_json_str(sb, s->br_name[0] ? s->br_name : "-");
		sb_puts(sb, ",\"pon_ifname\":");
		sb_put_json_str(sb, s->pon_ifname[0] ? s->pon_ifname : "-");
		sb_puts(sb, ",\"mcast_ifname\":");
		sb_put_json_str(sb, s->mcast_ifname);
		sb_puts(sb, ",\"lan_ports\":");
		sb_put_json_str(sb, lan_str);
		sb_appendf(sb,
			   ",\"vlan_filtered\":%s,\"br_vid\":%u,\"uni_vid\":%u,"
			   "\"wire_vid\":%u,\"mcast_vid\":%u,\"lan_vid\":%u,"
			   "\"vlan_act\":",
			   s->vlan_filtered ? "true" : "false",
			   (unsigned int)s->br_vid,
			   (unsigned int)s->uni_vid,
			   (unsigned int)s->wire_vid,
			   (unsigned int)s->mcast_vid,
			   (unsigned int)s->lan_vid);
		sb_put_json_str(sb, l2br_vlan_act_str(s->vlan_act));
		sb_appendf(sb,
			   ",\"pon_pcp\":%u,\"lan_pcp\":%u,\"gem_id\":%u,"
			   "\"tcont_idx\":%u,\"usch_qid\":%u,"
			   "\"lan_port_mask\":%u,\"lan_tag_mask\":%u,"
			   "\"fdb_learned\":%u,\"fdb_hw_active\":%u,"
			   "\"tx_mon_slot\":%d,\"rx_mon_slot\":%d,"
			   "\"ugem_tx_pkts\":%u,\"ugem_tx_bytes\":%u,"
			   "\"drsmt_rx_pkts\":%u,\"drsmt_rx_bytes\":%u}",
			   (unsigned int)s->pon_pcp,
			   (unsigned int)s->lan_pcp,
			   (unsigned int)s->gem_id,
			   (unsigned int)s->tcont_idx,
			   (unsigned int)s->usch_qid,
			   (unsigned int)s->lan_port_mask,
			   (unsigned int)s->lan_tag_mask,
			   (unsigned int)s->fdb_learned,
			   (unsigned int)s->fdb_hw_active,
			   (int)s->tx_mon_slot, (int)s->rx_mon_slot,
			   (unsigned int)s->ugem_cnt[1],
			   (unsigned int)s->ugem_cnt[0],
			   (unsigned int)s->drsmt_cnt[0],
			   (unsigned int)s->drsmt_cnt[1]);
	}
	sb_puts(sb, "]}");
}

static void print_l2br_human(const struct zte_pon_l2br_status *l2,
			     bool header)
{
	unsigned int k;

	if (header)
		printf("=== ZTE ZX279133 D-13 v2 Optical L2 Bridge Offload ===\n");
	printf("L2 Bridge Offload  : ppu_armed=%u active_bridges=%u fdb_hw=%u/%u wan_port=%u pon_pkts(rx=%u,tx=%u)\n",
	       (unsigned int)l2->ppu_armed,
	       (unsigned int)l2->active_count,
	       (unsigned int)l2->fdb_hw_programmed,
		(unsigned int)l2->fdb_cache_used,
	       (unsigned int)l2->active_wan_port,
	       (unsigned int)l2->pon_sta_rx_pkts,
	       (unsigned int)l2->pon_sta_tx_pkts);
	for (k = 0; k < ZTE_PON_MAX_L2BR_SLOTS; k++) {
		const struct zte_pon_l2br_slot_info *s = &l2->slots[k];
		char lan_str[64];

		if (!s->active)
			continue;
		if (l2->version >= 2U && s->lan_ports[0]) {
			snprintf(lan_str, sizeof(lan_str), "%.63s", s->lan_ports);
		} else {
			format_lan_ports_mask(s->lan_port_mask, s->lan_tag_mask,
					      s->lan_vid, s->vlan_filtered != 0U,
					      lan_str, sizeof(lan_str));
		}
		printf("  L2B Slot[%u]      : %s (%s%s%s <-> %s) uni=%u wire=%u(%s,pcp=%u) gem=%u tcont=%u usch=%u fdb=%u/%u",
		       k, s->br_name[0] ? s->br_name : "-",
		       s->pon_ifname[0] ? s->pon_ifname : "-",
		       s->mcast_ifname[0] ? "+" : "",
		       s->mcast_ifname[0] ? s->mcast_ifname : "",
		       lan_str,
		       (unsigned int)s->uni_vid,
		       (unsigned int)s->wire_vid,
		       l2br_vlan_act_str(s->vlan_act),
		       (unsigned int)s->pon_pcp,
		       (unsigned int)s->gem_id,
		       (unsigned int)s->tcont_idx,
		       (unsigned int)s->usch_qid,
		       (unsigned int)s->fdb_hw_active,
		       (unsigned int)s->fdb_learned);
		if (s->tx_mon_slot >= 0 || s->rx_mon_slot >= 0) {
			printf(" hw_gem(tx=%u/%uB,rx=%u/%uB)",
			       (unsigned int)s->ugem_cnt[1],
			       (unsigned int)s->ugem_cnt[0],
			       (unsigned int)s->drsmt_cnt[0],
			       (unsigned int)s->drsmt_cnt[1]);
		}
		printf("\n");
	}
}

static int cmd_l2br(const char *dev_path, bool as_json)
{
	struct zte_pon_l2br_status l2;
	struct zte_strbuf sb;
	bool ok = read_l2br_status(dev_path, &l2);

	if (as_json) {
		sb_init(&sb, 1024);
		append_l2br_json(&sb, &l2, ok);
		sb_puts(&sb, "\n");
		if (!sb.oom && sb.buf)
			fputs(sb.buf, stdout);
		sb_free(&sb);
		return 0;
	}
	if (!ok) {
		fprintf(stderr, "zte-ponctl: L2 bridge status unavailable on %s\n",
			dev_path);
		return 1;
	}
	print_l2br_human(&l2, true);
	return 0;
}

static bool query_kernel_datapath_json(const char *dev_path, struct zte_strbuf *sb)
{
	struct zte_pon_info info;
	struct zte_pon_diag_snap snap;
	uint32_t i, cnt;
	int fd;

	fd = open_pon_rdonly(dev_path, &info);
	if (fd < 0)
		return false;
	memset(&snap, 0, sizeof(snap));
	if (ioctl(fd, ZTE_PON_IOC_GET_DIAG_SNAP, &snap) < 0) {
		close(fd);
		return false;
	}
	close(fd);

	cnt = snap.flow_count;
	if (cnt > ZTE_PON_MAX_FLOWS)
		cnt = ZTE_PON_MAX_FLOWS;

	sb_appendf(sb, "{\"service_ready\":%s,\"source\":\"kernel\",\"count\":%u,\"candidates\":[",
		   info.service_ready ? "true" : "false",
		   (unsigned int)cnt);
	for (i = 0; i < cnt; i++) {
		const struct zte_pon_diag_flow *f = &snap.flows[i];
		uint16_t compat_vid = (f->uni_vid >= 1U && f->uni_vid <= 4094U) ? f->uni_vid :
				      ((f->ani_vid >= 1U && f->ani_vid <= 4094U) ? f->ani_vid : 4096U);

		if (i > 0)
			sb_puts(sb, ",");
		sb_appendf(sb,
			   "{\"alloc_id\":%u,\"gem_id\":%u,\"tcont\":%u,\"vlan_id\":%u,"
			   "\"uni_vid\":%u,\"ani_vid\":%u,\"vlan_act\":%u,\"vlan_act_str\":",
			   (unsigned int)f->alloc_id,
			   (unsigned int)f->gem_id,
			   (unsigned int)f->tcont_idx,
			   (unsigned int)compat_vid,
			   (unsigned int)f->uni_vid,
			   (unsigned int)f->ani_vid,
			   (unsigned int)f->vlan_act);
		sb_put_json_str(sb, l2br_vlan_act_str(f->vlan_act));
		sb_appendf(sb, ",\"pbit_mask\":null,\"multicast\":%s,\"aes_enable\":%s}",
			   f->multicast ? "true" : "false",
			   f->aes_enable ? "true" : "false");
	}
	sb_puts(sb, "]}");
	return !sb->oom && sb->buf != NULL;
}

static int cmd_status_json(const char *dev_path, const char *pon_cfg_path,
			   const char *sock_path)
{
	struct zte_factory_info fac;
	struct zte_uci_cfg ucfg;
	struct zte_pon_info info;
	struct zte_pon_l2br_status l2st;
	struct pon_sysfs_extra ex;
	struct pon_optical_telemetry opt;
	struct pon_netdev_stat pon_nd, vlans[16];
	struct zte_strbuf sb, pond_sb, dp_sb;
	bool have_drv = false, have_l2br = false, have_pond, have_dp;
	uint8_t fec = 0;
	char onu_id_buf[32], tag_hex[20];
	size_t nvlan, i;
	int fd;

	(void)zte_load_factory_info(&fac, false);
	(void)zte_load_uci_cfg(pon_cfg_path, "/etc/config/zte-pon", &fac, &ucfg);

	memset(&info, 0, sizeof(info));
	memset(&l2st, 0, sizeof(l2st));
	fd = open_pon_rdonly(dev_path, &info);
	if (fd >= 0) {
		have_drv = true;
		fec = zte_read_epon_fec(fd, &info);
		have_l2br = (ioctl(fd, ZTE_PON_IOC_GET_L2BR, &l2st) == 0);
		close(fd);
	} else {
		info.pon_mode = ucfg.pon_mode;
		info.loid_auth_status = 0xffU;
	}

	load_sysfs_extra(ucfg.netdev, &ex);
	read_optical_telemetry(ucfg.i2c_bus, &opt);
	read_netdev_stat(ucfg.netdev, &pon_nd);
	nvlan = collect_pon_vlan_stats(ucfg.netdev, vlans, 16U);

	sb_init(&pond_sb, 1024);
	sb_init(&dp_sb, 1024);
	have_pond = query_pond_ipc(sock_path, "STATUS\n", &pond_sb);
	have_dp = query_pond_ipc(sock_path, "DATAPATH\n", &dp_sb);
	if (!have_dp) {
		if (dp_sb.buf) {
			dp_sb.len = 0;
			dp_sb.buf[0] = '\0';
		}
		have_dp = query_kernel_datapath_json(dev_path, &dp_sb);
	}

	if (!have_drv || info.onu_id >= 0x3feU)
		snprintf(onu_id_buf, sizeof(onu_id_buf), "-");
	else
		snprintf(onu_id_buf, sizeof(onu_id_buf), "%u (0x%03x)",
			 (unsigned int)info.onu_id, (unsigned int)info.onu_id);
	zte_bytes_to_hex(info.pon_tag, 8U, tag_hex, false);

	sb_init(&sb, 4096);
	sb_puts(&sb, "{\"schema_version\":2,\"driver\":{");
	sb_puts(&sb, "\"present\":");
	sb_puts(&sb, have_drv ? "true" : "false");
	if (fec & ZTE_EPON_FEC_VALID)
		sb_appendf(&sb, ",\"fec_rx_en\":%s,\"fec_tx_en\":%s",
			   (fec & ZTE_EPON_FEC_RX) ? "true" : "false",
			   (fec & ZTE_EPON_FEC_TX) ? "true" : "false");
	sb_puts(&sb, ",\"mode\":");
	sb_put_json_str(&sb, zte_mode_to_str(info.pon_mode));
	sb_appendf(&sb, ",\"mode_id\":%u", (unsigned int)info.pon_mode);
	sb_puts(&sb, ",\"onu_state\":");
	sb_put_json_str(&sb, have_drv ?
			zte_onu_state_str(info.onu_state, info.pon_mode) : "Driver Unloaded");
	sb_appendf(&sb, ",\"onu_state_num\":%u", (unsigned int)info.onu_state);
	sb_puts(&sb, ",\"initialized\":");
	sb_put_json_str(&sb, info.initialized ? "1" : "0");
	sb_puts(&sb, ",\"init_stage\":");
	sb_put_json_str(&sb, ex.init_stage);
	sb_puts(&sb, ",\"tx_enabled\":");
	sb_put_json_str(&sb, info.tx_enabled ? "1" : "0");
	sb_puts(&sb, ",\"rx_los\":");
	sb_put_json_str(&sb, (!have_drv || info.rx_los) ? "1" : "0");
	sb_puts(&sb, ",\"bosa_opsd\":");
	sb_put_json_str(&sb, info.bosa_opsd ? "1" : "0");
	sb_puts(&sb, ",\"pll_locked\":");
	sb_put_json_str(&sb, info.pll_locked ? "1" : "0");
	sb_puts(&sb, ",\"cdr_locked\":");
	sb_put_json_str(&sb, info.cdr_locked ? "1" : "0");
	sb_puts(&sb, ",\"ds_synced\":");
	sb_put_json_str(&sb, info.ds_synced ? "1" : "0");
	sb_puts(&sb, ",\"keys_derived\":");
	sb_put_json_str(&sb, info.keys_derived ? "1" : "0");
	sb_puts(&sb, ",\"omci_mic_verified\":");
	sb_put_json_str(&sb, info.omci_mic_verified ? "1" : "0");
	sb_puts(&sb, ",\"service_ready\":");
	sb_put_json_str(&sb, info.service_ready ? "1" : "0");
	sb_puts(&sb, ",\"regid_set\":");
	sb_put_json_str(&sb, (ex.regid_set || ucfg.regid[0]) ? "1" : "0");

	if (info.loid_auth_status != 0xffU)
		sb_appendf(&sb, ",\"loid_auth_status\":\"%u\"",
			   (unsigned int)info.loid_auth_status);
	else
		sb_puts(&sb, ",\"loid_auth_status\":\"\"");

	sb_puts(&sb, ",\"onu_id\":");
	sb_put_json_str(&sb, onu_id_buf);
	sb_appendf(&sb, ",\"onu_id_num\":%u,\"flow_count\":%u",
		   (unsigned int)info.onu_id, (unsigned int)info.flow_count);
	sb_appendf(&sb, ",\"eqd\":\"%u\"", (unsigned int)info.eqd);
	sb_appendf(&sb, ",\"ploam_rx_cnt\":\"%u\",\"ploam_tx_cnt\":\"%u\"",
		   (unsigned int)info.ploam_rx_cnt, (unsigned int)info.ploam_tx_cnt);
	sb_puts(&sb, ",\"last_ploam_id\":");
	sb_put_json_str(&sb, ex.last_ploam_id[0] ? ex.last_ploam_id : "-");
	sb_appendf(&sb, ",\"omci_rx_cnt\":\"%u\",\"omci_tx_cnt\":\"%u\"",
		   (unsigned int)info.omci_rx_cnt, (unsigned int)info.omci_tx_cnt);
	sb_appendf(&sb, ",\"fifo_recoveries\":\"%u\",\"omci_fifo_recoveries\":%u",
		   (unsigned int)info.omci_fifo_recoveries,
		   (unsigned int)info.omci_fifo_recoveries);
	sb_appendf(&sb, ",\"deactivate_cnt\":\"%u\",\"disable_sn_cnt\":\"%u\"",
		   (unsigned int)info.deactivate_cnt, (unsigned int)info.disable_sn_cnt);
	sb_appendf(&sb, ",\"o5_stall_recoveries\":%u,\"ugem_omcc_tx_pkts\":%u",
		   (unsigned int)info.o5_stall_recoveries,
		   (unsigned int)info.ugem_omcc_tx_pkts);
	sb_appendf(&sb, ",\"irq_cnt\":%llu,\"sn_burst_tx_cnt\":%u",
		   (unsigned long long)ex.irq_cnt, (unsigned int)ex.sn_burst_tx_cnt);
	sb_appendf(&sb, ",\"key_ctrl_rx\":%u,\"key_report_tx\":%u",
		   (unsigned int)ex.key_ctrl_rx, (unsigned int)ex.key_report_tx);
	sb_appendf(&sb, ",\"active_tx_path\":%u,\"omci_tx_mode\":%u,\"omci_ik_mode\":%u",
		   (unsigned int)info.active_tx_path,
		   (unsigned int)info.omci_tx_mode,
		   (unsigned int)info.omci_ik_mode);
	sb_puts(&sb, ",\"serdes_sequence\":");
	sb_put_json_str(&sb, ex.serdes_sequence);
	sb_puts(&sb, ",\"xgmac_sn_reg\":");
	sb_put_json_str(&sb, ex.xgmac_sn_reg[0] ? ex.xgmac_sn_reg : info.sn);
	sb_puts(&sb, ",\"sn\":");
	sb_put_json_str(&sb, info.sn[0] ? info.sn : ucfg.sn);
	sb_puts(&sb, ",\"loid\":");
	sb_put_json_str(&sb, info.loid[0] ? info.loid : ucfg.loid);
	sb_puts(&sb, ",\"pon_tag\":");
	sb_put_json_str(&sb, tag_hex);
	sb_puts(&sb, "}");

	/* Factory section (never expose loid_passwd in status JSON!) */
	sb_puts(&sb, ",\"factory\":{");
	sb_puts(&sb, "\"param_partition\":");
	sb_put_json_str(&sb, fac.param_part[0] ? fac.param_part : "missing");
	sb_puts(&sb, ",\"model\":");
	sb_put_json_str(&sb, fac.model);
	sb_puts(&sb, ",\"hw_ver\":");
	sb_put_json_str(&sb, fac.hw_ver);
	sb_puts(&sb, ",\"sn\":");
	sb_put_json_str(&sb, fac.sn);
	sb_puts(&sb, ",\"vendor_id\":");
	sb_put_json_str(&sb, fac.vendor_id);
	sb_puts(&sb, ",\"vssn\":");
	sb_put_json_str(&sb, fac.vssn);
	sb_puts(&sb, ",\"mac\":");
	sb_put_json_str(&sb, fac.mac);
	sb_puts(&sb, ",\"regid\":");
	sb_put_json_str(&sb, fac.regid);
	sb_puts(&sb, ",\"loid\":");
	sb_put_json_str(&sb, fac.loid);
	sb_appendf(&sb, ",\"has_loid_password\":%s}",
		   fac.loid_passwd[0] ? "true" : "false");

	/* Optical BOSA / GN28L97 section */
	sb_puts(&sb, ",\"optical\":{");
	sb_puts(&sb, "\"i2c_bus\":");
	sb_put_json_str(&sb, opt.i2c_bus);
	sb_puts(&sb, ",\"chip\":");
	sb_put_json_str(&sb, opt.chip);
	sb_puts(&sb, ",\"calib_partition\":");
	sb_put_json_str(&sb, opt.calib_part);
	sb_puts(&sb, ",\"calib_status\":");
	sb_put_json_str(&sb, opt.calib_status);
	sb_appendf(&sb, ",\"calib_bytes\":%u,\"calib_busy\":%s",
		   (unsigned int)opt.calib_bytes,
		   opt.calib_busy ? "true" : "false");
	sb_puts(&sb, ",\"a2_status\":");
	sb_put_json_str(&sb, opt.a2_status);
	sb_puts(&sb, ",\"a2_page\":");
	sb_put_json_str(&sb, opt.a2_page);
	sb_puts(&sb, ",\"apd_lut_head\":");
	sb_put_json_str(&sb, opt.apd_lut_head);
	if (opt.valid_ddm) {
		sb_appendf(&sb,
			   ",\"temp_c\":%.2f,\"vcc_v\":%.3f,\"tx_bias_ma\":%.2f,"
			   "\"tx_power_dbm\":%.2f,\"rx_power_dbm\":%.2f}",
			   opt.temp_c, opt.vcc_v, opt.tx_bias_ma,
			   opt.tx_power_dbm, opt.rx_power_dbm);
	} else {
		sb_puts(&sb,
			",\"temp_c\":null,\"vcc_v\":null,\"tx_bias_ma\":null,"
			"\"tx_power_dbm\":null,\"rx_power_dbm\":null}");
	}

	/* Netdevs: native PON netdev + '<pon>.<vid>' VLAN subinterfaces ONLY */
	sb_puts(&sb, ",\"netdevs\":{\"pon\":");
	append_netdev_json(&sb, &pon_nd, true);
	sb_puts(&sb, ",\"vlans\":[");
	for (i = 0; i < nvlan; i++) {
		if (i > 0)
			sb_puts(&sb, ",");
		append_netdev_json(&sb, &vlans[i], true);
	}
	sb_puts(&sb, "]}");

	sb_appendf(&sb, ",\"sysfs\":{\"service_ready\":\"%u\",\"omci_tx_mode\":\"%u\",\"omci_ik_mode\":\"%u\"}",
		   info.service_ready ? 1U : 0U,
		   (unsigned int)info.omci_tx_mode,
		   (unsigned int)info.omci_ik_mode);

	sb_puts(&sb, ",\"pond\":");
	sb_puts(&sb, have_pond ? pond_sb.buf : "null");
	sb_puts(&sb, ",\"datapath\":");
	sb_puts(&sb, have_dp ? dp_sb.buf : "null");
	sb_puts(&sb, ",\"l2br\":");
	append_l2br_json(&sb, &l2st, have_l2br);
	{
		struct zte_fttr_status fttr_st;
		char fttr_json[2048];
		int fn;

		zte_fttr_collect_status(-1, NULL, &fttr_st);
		fn = zte_fttr_format_json(&fttr_st, fttr_json, sizeof(fttr_json));
		sb_puts(&sb, ",\"fttr\":");
		if (fn > 0 && (size_t)fn < sizeof(fttr_json))
			sb_puts(&sb, fttr_json);
		else
			sb_puts(&sb, "{\"present\":false}");
	}
	sb_puts(&sb, "}\n");

	if (!sb.oom && sb.buf)
		fputs(sb.buf, stdout);

	sb_free(&sb);
	sb_free(&pond_sb);
	sb_free(&dp_sb);
	zte_secure_zero(&fac, sizeof(fac));
	zte_secure_zero(&ucfg, sizeof(ucfg));
	return 0;
}

static int cmd_status_human(const char *dev_path, const char *pon_cfg_path,
			    const char *sock_path)
{
	struct zte_factory_info fac;
	struct zte_uci_cfg ucfg;
	struct zte_pon_info info;
	struct zte_pon_l2br_status l2st;
	struct pon_sysfs_extra ex;
	struct pon_optical_telemetry opt;
	struct pon_netdev_stat pon_nd, vlans[16];
	struct zte_strbuf pond_sb, dp_sb;
	bool have_l2br;
	size_t nvlan, i;
	int fd;

	(void)zte_load_factory_info(&fac, false);
	(void)zte_load_uci_cfg(pon_cfg_path, "/etc/config/zte-pon", &fac, &ucfg);

	fd = open_pon_rdonly(dev_path, &info);
	if (fd < 0) {
		fprintf(stderr, "zte-ponctl: %s unavailable (%s)\n",
			dev_path, strerror(-fd));
		zte_secure_zero(&fac, sizeof(fac));
		zte_secure_zero(&ucfg, sizeof(ucfg));
		return 1;
	}
	memset(&l2st, 0, sizeof(l2st));
	have_l2br = (ioctl(fd, ZTE_PON_IOC_GET_L2BR, &l2st) == 0);
	close(fd);

	load_sysfs_extra(ucfg.netdev, &ex);
	read_optical_telemetry(ucfg.i2c_bus, &opt);
	read_netdev_stat(ucfg.netdev, &pon_nd);
	nvlan = collect_pon_vlan_stats(ucfg.netdev, vlans, 16U);

	printf("=== ZTE ZX279133 Native PON Status (ABI v%u) ===\n",
	       (unsigned int)info.abi_version);
	printf("Model / Factory SN : %s (%s) / %s\n",
	       fac.model[0] ? fac.model : ucfg.equipment_id,
	       fac.hw_ver[0] ? fac.hw_ver : ucfg.hw_ver,
	       fac.sn[0] ? fac.sn : "-");
	printf("PON Mode / State   : %s -> %s (init=%u, tx_laser=%u)\n",
	       zte_mode_to_str(info.pon_mode),
	       zte_onu_state_str(info.onu_state, info.pon_mode),
	       (unsigned int)info.initialized,
	       (unsigned int)info.tx_enabled);
	printf("Signal / SerDes    : LOS=%u OPSD=%u PLL=%u CDR=%u SYNC=%u (%s)\n",
	       (unsigned int)info.rx_los, (unsigned int)info.bosa_opsd,
	       (unsigned int)info.pll_locked, (unsigned int)info.cdr_locked,
	       (unsigned int)info.ds_synced, ex.serdes_sequence);
	printf("ONU-ID / EqD       : %u (%#x) / %u\n",
	       (unsigned int)info.onu_id, (unsigned int)info.onu_id,
	       (unsigned int)info.eqd);
	printf("Active SN / LOID   : %s / %s (auth=%s)\n",
	       info.sn[0] ? info.sn : "-",
	       info.loid[0] ? info.loid : "-",
	       info.loid_auth_status == 0xffU ? "unreported" :
	       zte_auth_meaning_str((int)info.loid_auth_status));
	printf("PLOAM / OMCI Cnts  : PLOAM rx=%u tx=%u | OMCI rx=%u tx=%u ugem_tx=%u mic_ok=%u\n",
	       (unsigned int)info.ploam_rx_cnt, (unsigned int)info.ploam_tx_cnt,
	       (unsigned int)info.omci_rx_cnt, (unsigned int)info.omci_tx_cnt,
	       (unsigned int)info.ugem_omcc_tx_pkts,
	       (unsigned int)info.omci_mic_verified);
	printf("IRQ / Recoveries   : irq=%llu fifo_recov=%u o5_recov=%u deact=%u dis_sn=%u\n",
	       (unsigned long long)ex.irq_cnt,
	       (unsigned int)info.omci_fifo_recoveries,
	       (unsigned int)info.o5_stall_recoveries,
	       (unsigned int)info.deactivate_cnt,
	       (unsigned int)info.disable_sn_cnt);
	if (opt.valid_ddm) {
		printf("Optical %s    : RX=%.2f dBm TX=%.2f dBm Bias=%.2f mA Temp=%.2f C Vcc=%.3f V (%s)\n",
		       opt.chip[0] ? opt.chip : "BOSA",
		       opt.rx_power_dbm, opt.tx_power_dbm, opt.tx_bias_ma,
		       opt.temp_c, opt.vcc_v, opt.calib_status);
	} else {
		printf("Optical %s    : DDM=%s calib=%s (bus=%s)\n",
		       opt.chip[0] ? opt.chip : "BOSA",
		       opt.a2_status, opt.calib_status, opt.i2c_bus);
	}
	printf("Datapath / Netdevs : service_ready=%u flows=%u | %s(%s, mac=%s, carrier=%d, rx=%llu, tx=%llu)\n",
	       (unsigned int)info.service_ready,
	       (unsigned int)info.flow_count,
	       pon_nd.name, pon_nd.operstate,
	       pon_nd.mac[0] ? pon_nd.mac : "-",
	       pon_nd.carrier,
	       (unsigned long long)pon_nd.rx_packets,
	       (unsigned long long)pon_nd.tx_packets);
	for (i = 0; i < nvlan; i++) {
		printf("  VLAN Subif       : %s (%s, carrier=%d, rx=%llu, tx=%llu)\n",
		       vlans[i].name, vlans[i].operstate, vlans[i].carrier,
		       (unsigned long long)vlans[i].rx_packets,
		       (unsigned long long)vlans[i].tx_packets);
	}
	if (have_l2br)
		print_l2br_human(&l2st, false);

	sb_init(&pond_sb, 512);
	sb_init(&dp_sb, 512);
	if (query_pond_ipc(sock_path, "STATUS\n", &pond_sb))
		printf("Daemon Status      : %s\n", pond_sb.buf);
	if (query_pond_ipc(sock_path, "DATAPATH\n", &dp_sb))
		printf("Daemon Datapath    : %s\n", dp_sb.buf);
	else if (query_kernel_datapath_json(dev_path, &dp_sb))
		printf("Kernel Datapath    : %s\n", dp_sb.buf);
	sb_free(&pond_sb);
	sb_free(&dp_sb);

	zte_secure_zero(&fac, sizeof(fac));
	zte_secure_zero(&ucfg, sizeof(ucfg));
	return 0;
}

static int send_kernel_cfg(const char *dev_path, const struct zte_pon_config *kcfg)
{
	int fd = open(dev_path, O_RDONLY | O_CLOEXEC);
	int ret = 0;

	if (fd < 0) {
		fprintf(stderr, "zte-ponctl: open %s failed: %s\n",
			dev_path, strerror(errno));
		return 1;
	}
	if (ioctl(fd, ZTE_PON_IOC_SET_CONFIG, kcfg) < 0) {
		fprintf(stderr, "zte-ponctl: ZTE_PON_IOC_SET_CONFIG failed: %s\n",
			strerror(errno));
		ret = 1;
	}
	close(fd);
	return ret;
}

static void notify_pond_reload(const char *sock_path)
{
	struct zte_strbuf resp;

	sb_init(&resp, 128);
	(void)query_pond_ipc(sock_path, "RELOAD\n", &resp);
	sb_free(&resp);
}

static int apply_pon_netdev_mac(const struct zte_factory_info *fac,
				const struct zte_uci_cfg *ucfg,
				bool quiet_missing);

static int cmd_apply(const char *dev_path, const char *pon_cfg_path,
		     const char *sock_path, bool force_reinit,
		     const char *override_mode)
{
	struct zte_factory_info fac;
	struct zte_uci_cfg ucfg;
	struct zte_pon_config kcfg;
	int rc;

	(void)zte_load_factory_info(&fac, false);
	(void)zte_load_uci_cfg(pon_cfg_path, "/etc/config/zte-pon", &fac, &ucfg);

	memset(&kcfg, 0, sizeof(kcfg));
	if (!ucfg.enabled && !override_mode) {
		kcfg.flags = ZTE_PON_CFG_F_STOP_LASER;
		rc = send_kernel_cfg(dev_path, &kcfg);
		notify_pond_reload(sock_path);
		zte_secure_zero(&fac, sizeof(fac));
		zte_secure_zero(&ucfg, sizeof(ucfg));
		return rc;
	}

	/* Apply custom PON MAC (or restore factory MAC if cleared) before link init */
	(void)apply_pon_netdev_mac(&fac, &ucfg, true);

	kcfg.pon_mode = override_mode ? zte_mode_from_str(override_mode) : ucfg.pon_mode;
	kcfg.flags = ZTE_PON_CFG_F_SET_MODE | ZTE_PON_CFG_F_SET_TUNING;
	if (force_reinit)
		kcfg.flags |= ZTE_PON_CFG_F_FORCE_REINIT;
	kcfg.omci_tx_mode = ucfg.omci_tx_mode;
	kcfg.omci_ik_mode = ucfg.omci_ik_mode;

	if (ucfg.sn[0]) {
		kcfg.flags |= ZTE_PON_CFG_F_SET_CRED;
		snprintf(kcfg.sn, sizeof(kcfg.sn), "%s", ucfg.sn);
		snprintf(kcfg.loid, sizeof(kcfg.loid), "%s", ucfg.loid);
		snprintf(kcfg.loid_passwd, sizeof(kcfg.loid_passwd), "%s", ucfg.loid_passwd);
		snprintf(kcfg.regid, sizeof(kcfg.regid), "%s", ucfg.regid);
	}

	rc = send_kernel_cfg(dev_path, &kcfg);
	if (rc == 0)
		notify_pond_reload(sock_path);

	zte_secure_zero(&kcfg, sizeof(kcfg));
	zte_secure_zero(&fac, sizeof(fac));
	zte_secure_zero(&ucfg, sizeof(ucfg));
	return rc;
}

static const char *epon_oam_code_name(uint8_t code)
{
	switch (code) {
	case 0x00U: return "Information";
	case 0x01U: return "EventNotification";
	case 0x02U: return "VariableRequest";
	case 0x03U: return "VariableResponse";
	case 0x04U: return "LoopbackControl";
	case 0xfeU: return "OrgSpecific";
	default:    return "Unknown";
	}
}

static const char *ctc_ext_opcode_name(uint8_t op)
{
	switch (op) {
	case 0x01U: return "ExtVarRequest";
	case 0x02U: return "ExtVarResponse";
	case 0x03U: return "ExtSetRequest";
	case 0x04U: return "ExtSetResponse";
	case 0x05U: return "OnuAuth";
	case 0x06U: return "SwUpgrade";
	case 0x09U: return "Churning";
	case 0x0aU: return "DBA";
	case 0xffU: return "Event";
	default:    return "Unknown";
	}
}

static const char *ctc_leaf_name(uint8_t branch, uint16_t leaf)
{
	if (branch == 0x07U) {
		switch (leaf) {
		case 0x0025U: return "aPhyAdminState";
		case 0x004fU: return "aAutoNegAdminState";
		case 0x0139U: return "aFECAbility";
		case 0x013aU: return "aFECmode";
		default:      return "IEEEAttr";
		}
	}
	if (branch == 0x09U) {
		switch (leaf) {
		case 0x0005U: return "acPhyAdminControl";
		case 0x000bU: return "acAutoNegRestart";
		case 0x000cU: return "acAutoNegAdminControl";
		default:      return "IEEEAction";
		}
	}
	if (branch == 0xc7U) {
		switch (leaf) {
		case 0x0001U: return "OnuSN";
		case 0x0002U: return "FirmwareVersion";
		case 0x0003U: return "ChipsetID";
		case 0x0004U: return "OnuCapabilities1";
		case 0x0005U: return "OpticalDiag";
		case 0x0006U: return "ServiceSLA";
		case 0x0007U: return "OnuCapabilities2";
		case 0x0008U: return "HoldoverConfig";
		case 0x000bU: return "ActivePONIF";
		case 0x000cU: return "OnuCapabilities3";
		case 0x000dU: return "PowerSavingCap";
		case 0x000eU: return "PowerSavingCfg";
		case 0x000fU: return "OnuProtectParams";
		case 0x0011U: return "EthPortLinkState";
		case 0x0012U: return "EthPortPause";
		case 0x0013U: return "EthPortPolicing";
		case 0x0016U: return "EthPortDSRateLimit";
		case 0x0017U: return "PortLoopDetect";
		case 0x0021U: return "PortVLAN";
		case 0x0031U: return "ClassAndMarking";
		case 0x0041U: return "MulticastVLAN";
		case 0x0042U: return "MulticastTagOper";
		case 0x0043U: return "MulticastSwitch";
		case 0x0044U: return "MulticastControl";
		case 0x0045U: return "GroupNumMax";
		case 0x0046U: return "FastLeaveAbility";
		case 0x0047U: return "FastLeaveAdminState";
		default:      return "CtcAttr";
		}
	}
	if (branch == 0xc9U) {
		switch (leaf) {
		case 0x0001U: return "ResetONU";
		case 0x0002U: return "SleepControl";
		case 0x0048U: return "FastLeaveAdminControl";
		default:      return "CtcAction";
		}
	}
	if (branch == 0x36U || branch == 0x37U)
		return "ObjectContext";
	return "Unknown";
}

struct decoded_epon_oam {
	uint8_t dst_mac[6];
	uint8_t src_mac[6];
	uint16_t flags;
	uint8_t code;
	bool has_oui;
	uint8_t oui[3];
	bool is_ctc;
	bool has_ext_opcode;
	uint8_t ext_opcode;
	char summary[160];
};

static bool decode_epon_oam_frame(const uint8_t *pdu, size_t len,
				  struct decoded_epon_oam *out)
{
	static const uint8_t slow_mac[6] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x02 };
	size_t off = 18U;
	int n;

	if (!pdu || !out || len < 18U)
		return false;
	if (memcmp(pdu, slow_mac, 6U) != 0 ||
	    pdu[12] != 0x88U || pdu[13] != 0x09U || pdu[14] != 0x03U)
		return false;

	memset(out, 0, sizeof(*out));
	memcpy(out->dst_mac, &pdu[0], 6U);
	memcpy(out->src_mac, &pdu[6], 6U);
	out->flags = (uint16_t)(((uint16_t)pdu[15] << 8) | pdu[16]);
	out->code = pdu[17];

	if (out->code == 0xfeU && len >= 21U) {
		out->has_oui = true;
		memcpy(out->oui, &pdu[18], 3U);
		out->is_ctc = (pdu[18] == 0x11U && pdu[19] == 0x11U &&
			       pdu[20] == 0x11U);
		if (out->is_ctc && len >= 22U) {
			out->has_ext_opcode = true;
			out->ext_opcode = pdu[21];
			n = snprintf(out->summary, sizeof(out->summary),
				     "CTC %s(0x%02x)",
				     ctc_ext_opcode_name(out->ext_opcode),
				     (unsigned int)out->ext_opcode);
			if (n < 0)
				n = 0;
			else if ((size_t)n >= sizeof(out->summary))
				n = (int)(sizeof(out->summary) - 1U);
			if ((out->ext_opcode == 0x01U || out->ext_opcode == 0x02U ||
			     out->ext_opcode == 0x03U || out->ext_opcode == 0x04U) &&
			    len >= 25U && (size_t)n < sizeof(out->summary)) {
				size_t p = 22U;
				unsigned int shown = 0;

				while (p + 3U <= len && shown < 3U &&
				       (size_t)n + 24U < sizeof(out->summary)) {
					uint8_t br = pdu[p];
					uint16_t lf;
					size_t rem;
					int w;

					if (br == 0x00U)
						break;
					lf = (uint16_t)(((uint16_t)pdu[p + 1U] << 8) |
							pdu[p + 2U]);
					if (br == 0x36U || br == 0x37U) {
						if (p + 4U <= len && pdu[p + 3U] < 0x80U &&
						    p + 4U + pdu[p + 3U] <= len) {
							p += 4U + pdu[p + 3U];
							continue;
						}
						break;
					}
					rem = sizeof(out->summary) - (size_t)n;
					w = snprintf(out->summary + n, rem,
						     " 0x%02x/0x%04x(%s)",
						     (unsigned int)br,
						     (unsigned int)lf,
						     ctc_leaf_name(br, lf));
					if (w > 0) {
						if ((size_t)w >= rem)
							n = (int)(sizeof(out->summary) - 1U);
						else
							n += w;
					}
					shown++;
					if (out->ext_opcode == 0x01U) {
						p += 3U;
					} else {
						if (p + 4U > len)
							break;
						if (pdu[p + 3U] >= 0x80U)
							p += 4U;
						else if (p + 4U + pdu[p + 3U] <= len)
							p += 4U + pdu[p + 3U];
						else
							break;
					}
				}
			} else if (out->ext_opcode == 0x05U && len >= 23U &&
				   (size_t)n + 16U < sizeof(out->summary)) {
				const char *sub = "Unknown";

				switch (pdu[22]) {
				case 0x01U: sub = "Request"; break;
				case 0x02U: sub = "Response"; break;
				case 0x03U: sub = "Success"; break;
				case 0x04U: sub = "Failure"; break;
				default: break;
				}
				snprintf(out->summary + n,
					 sizeof(out->summary) - (size_t)n,
					 " %s(0x%02x)", sub,
					 (unsigned int)pdu[22]);
			} else if (out->ext_opcode == 0x09U && len >= 24U &&
				   (size_t)n + 24U < sizeof(out->summary)) {
				const char *sub = (pdu[22] == 0x00U) ? "KeyReq" :
						  (pdu[22] == 0x01U) ? "NewKey" : "Other";
				snprintf(out->summary + n,
					 sizeof(out->summary) - (size_t)n,
					 " %s idx=%u", sub,
					 (unsigned int)pdu[23]);
			}
		} else {
			snprintf(out->summary, sizeof(out->summary),
				 "OrgSpecific OUI=%02x:%02x:%02x",
				 out->oui[0], out->oui[1], out->oui[2]);
		}
	} else if (out->code == 0x00U) {
		bool has_loc = false, has_rem = false, has_ctc_tlv = false;
		uint8_t ctc_ver = 0;

		while (off + 2U <= len) {
			uint8_t t = pdu[off];
			uint8_t l = pdu[off + 1U];

			if (t == 0x00U || l < 2U)
				break;
			if (t == 0xfeU && l >= 7U && off + 7U <= len &&
			    pdu[off + 2U] == 0x11U &&
			    pdu[off + 3U] == 0x11U &&
			    pdu[off + 4U] == 0x11U) {
				has_ctc_tlv = true;
				ctc_ver = pdu[off + 6U];
			}
			if (off + l > len)
				break;
			if (t == 0x01U)
				has_loc = true;
			else if (t == 0x02U)
				has_rem = true;
			off += l;
		}
		if (has_ctc_tlv)
			snprintf(out->summary, sizeof(out->summary),
				 "Info%s%s CTC-ExtTLV(ver=0x%02x)",
				 has_loc ? " Local" : "",
				 has_rem ? " Remote" : "",
				 (unsigned int)ctc_ver);
		else
			snprintf(out->summary, sizeof(out->summary),
				 "Info%s%s",
				 has_loc ? " Local" : "",
				 has_rem ? " Remote" : "");
	} else {
		snprintf(out->summary, sizeof(out->summary), "%s(0x%02x)",
			 epon_oam_code_name(out->code),
			 (unsigned int)out->code);
	}
	return true;
}

static void append_epon_oam_json(struct zte_strbuf *sb,
				 const struct decoded_epon_oam *oam)
{
	char dmac[20], smac[20];

	snprintf(dmac, sizeof(dmac), "%02x:%02x:%02x:%02x:%02x:%02x",
		 oam->dst_mac[0], oam->dst_mac[1], oam->dst_mac[2],
		 oam->dst_mac[3], oam->dst_mac[4], oam->dst_mac[5]);
	snprintf(smac, sizeof(smac), "%02x:%02x:%02x:%02x:%02x:%02x",
		 oam->src_mac[0], oam->src_mac[1], oam->src_mac[2],
		 oam->src_mac[3], oam->src_mac[4], oam->src_mac[5]);
	sb_appendf(sb,
		   ",\"protocol\":\"epon_oam\",\"ethertype\":\"0x8809\","
		   "\"dst_mac\":\"%s\",\"src_mac\":\"%s\",\"subtype\":3,"
		   "\"flags\":\"0x%04x\",\"flags_num\":%u,"
		   "\"oam_code\":\"0x%02x\",\"oam_code_num\":%u,"
		   "\"oam_code_name\":",
		   dmac, smac,
		   (unsigned int)oam->flags, (unsigned int)oam->flags,
		   (unsigned int)oam->code, (unsigned int)oam->code);
	sb_put_json_str(sb, epon_oam_code_name(oam->code));
	if (oam->has_oui) {
		sb_appendf(sb, ",\"oui\":\"%02x:%02x:%02x\",\"vendor\":\"%s\"",
			   oam->oui[0], oam->oui[1], oam->oui[2],
			   oam->is_ctc ? "CTC" : "unknown");
	}
	if (oam->has_ext_opcode) {
		sb_appendf(sb, ",\"ext_opcode\":\"0x%02x\",\"ext_opcode_num\":%u,"
			   "\"ext_opcode_name\":",
			   (unsigned int)oam->ext_opcode,
			   (unsigned int)oam->ext_opcode);
		sb_put_json_str(sb, ctc_ext_opcode_name(oam->ext_opcode));
	}
	sb_puts(sb, ",\"summary\":");
	sb_put_json_str(sb, oam->summary);
}

static int cmd_omci_dump(const char *dev_path, bool as_json)
{
	struct zte_pon_omci_cap cap;
	struct zte_strbuf sb;
	uint32_t i;
	int fd;

	fd = open(dev_path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "zte-ponctl: open %s failed: %s\n",
			dev_path, strerror(errno));
		return 1;
	}
	memset(&cap, 0, sizeof(cap));
	if (ioctl(fd, ZTE_PON_IOC_GET_OMCI_CAP, &cap) < 0) {
		fprintf(stderr, "zte-ponctl: ZTE_PON_IOC_GET_OMCI_CAP failed: %s\n",
			strerror(errno));
		close(fd);
		return 1;
	}
	close(fd);

	if (as_json) {
		sb_init(&sb, 4096);
		sb_appendf(&sb, "{\"total_captured\":%u,\"count\":%u,\"frames\":[",
			   (unsigned int)cap.total_captured,
			   (unsigned int)cap.count);
		for (i = 0; i < cap.count && i < ZTE_PON_OMCI_CAP_RING_SIZE; i++) {
			const struct zte_pon_omci_cap_entry *e = &cap.entries[i];
			size_t hex_len = e->len < 64U ? e->len : 64U;
			char hex[132];
			struct decoded_epon_oam oam;

			zte_bytes_to_hex(e->pdu, hex_len, hex, false);
			if (i > 0)
				sb_puts(&sb, ",");
			sb_appendf(&sb,
				   "{\"mono_ns\":%llu,\"dir\":\"%s\",\"len\":%u",
				   (unsigned long long)e->mono_ns,
				   e->dir == 1U ? "RX" : "TX",
				   (unsigned int)e->len);
			if (decode_epon_oam_frame(e->pdu, hex_len, &oam)) {
				append_epon_oam_json(&sb, &oam);
			} else {
				uint16_t tci = 0, cid = 0, eid = 0;
				uint8_t mt = 0, act = 0, dev_id = 0;

				if (hex_len >= 8U) {
					tci = (uint16_t)(((uint16_t)e->pdu[0] << 8) | e->pdu[1]);
					mt = e->pdu[2];
					act = mt & 0x1fU;
					dev_id = e->pdu[3];
					cid = (uint16_t)(((uint16_t)e->pdu[4] << 8) | e->pdu[5]);
					eid = (uint16_t)(((uint16_t)e->pdu[6] << 8) | e->pdu[7]);
				}
				sb_appendf(&sb,
					   ",\"mic_ok\":%s,\"tci\":%u,"
					   "\"dev_id\":\"0x%02x\",\"class_id\":%u,\"me_name\":",
					   e->mic_ok ? "true" : "false",
					   (unsigned int)tci,
					   (unsigned int)dev_id,
					   (unsigned int)cid);
				sb_put_json_str(&sb, zte_omci_me_name(cid));
				sb_appendf(&sb, ",\"entity_id\":%u,\"action\":%u,\"action_name\":",
					   (unsigned int)eid, (unsigned int)act);
				sb_put_json_str(&sb, zte_omci_action_name(act));
				sb_appendf(&sb, ",\"ak\":%s",
					   (mt & 0x20U) ? "true" : "false");
			}
			sb_puts(&sb, ",\"hex\":");
			sb_put_json_str(&sb, hex);
			sb_puts(&sb, "}");
		}
		sb_puts(&sb, "]}\n");
		if (!sb.oom && sb.buf)
			fputs(sb.buf, stdout);
		sb_free(&sb);
		return 0;
	}

	printf("=== OMCI / EPON OAM Ring Snapshot (captured=%u, showing=%u) ===\n",
	       (unsigned int)cap.total_captured, (unsigned int)cap.count);
	for (i = 0; i < cap.count && i < ZTE_PON_OMCI_CAP_RING_SIZE; i++) {
		const struct zte_pon_omci_cap_entry *e = &cap.entries[i];
		size_t cap_len = e->len < 64U ? e->len : 64U;
		size_t hex_len = e->len < 24U ? e->len : 24U;
		char hex[56];
		struct decoded_epon_oam oam;

		zte_bytes_to_hex(e->pdu, hex_len, hex, false);
		if (decode_epon_oam_frame(e->pdu, cap_len, &oam)) {
			printf("[%02u] %9.3fs %-2s len=%-3u OAM 0x8809 flags=%#06x %s %s\n",
			       (unsigned int)i,
			       (double)e->mono_ns / 1e9,
			       e->dir == 1U ? "RX" : "TX",
			       (unsigned int)e->len,
			       (unsigned int)oam.flags,
			       oam.summary,
			       hex);
		} else {
			uint16_t tci = 0, cid = 0, eid = 0;
			uint8_t mt = 0, act = 0, dev_id = 0;

			if (e->len >= 8U) {
				tci = (uint16_t)(((uint16_t)e->pdu[0] << 8) | e->pdu[1]);
				mt = e->pdu[2];
				act = mt & 0x1fU;
				dev_id = e->pdu[3];
				cid = (uint16_t)(((uint16_t)e->pdu[4] << 8) | e->pdu[5]);
				eid = (uint16_t)(((uint16_t)e->pdu[6] << 8) | e->pdu[7]);
			}
			printf("[%02u] %9.3fs %-2s len=%-3u mic=%u TCI=%#06x dev=%#04x %s%s %s(%u):%#06x %s\n",
			       (unsigned int)i,
			       (double)e->mono_ns / 1e9,
			       e->dir == 1U ? "RX" : "TX",
			       (unsigned int)e->len,
			       (unsigned int)e->mic_ok,
			       (unsigned int)tci,
			       (unsigned int)dev_id,
			       zte_omci_action_name(act),
			       (mt & 0x20U) ? "Resp" : "",
			       zte_omci_me_name(cid),
			       (unsigned int)cid,
			       (unsigned int)eid,
			       hex);
		}
	}
	return 0;
}

static int cmd_diag_snap(const char *dev_path, const char *out_path)
{
	struct zte_pon_diag_snap snap;
	FILE *fp;
	int fd;
	size_t wr;

	fd = open(dev_path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 1;
	memset(&snap, 0, sizeof(snap));
	if (ioctl(fd, ZTE_PON_IOC_GET_DIAG_SNAP, &snap) < 0) {
		close(fd);
		return 1;
	}
	close(fd);

	if (out_path && strcmp(out_path, "-") != 0) {
		fp = fopen(out_path, "wb");
		if (!fp)
			return 1;
		wr = fwrite(&snap, 1, sizeof(snap), fp);
		fclose(fp);
		return wr == sizeof(snap) ? 0 : 1;
	}
	wr = fwrite(&snap, 1, sizeof(snap), stdout);
	fflush(stdout);
	return wr == sizeof(snap) ? 0 : 1;
}

static int cmd_ddm(const char *pon_cfg_path)
{
	struct zte_uci_cfg ucfg;
	struct pon_optical_telemetry opt;

	(void)zte_load_uci_cfg(pon_cfg_path, "/etc/config/zte-pon", NULL, &ucfg);
	read_optical_telemetry(ucfg.i2c_bus, &opt);
	zte_secure_zero(&ucfg, sizeof(ucfg));
	printf("chip=%s\ni2c_bus=%s\ncalib_partition=%s\ncalib_status=%s\n"
	       "calib_bytes=%u\ncalib_busy=%u\na2_page=%s\na2_status=%s\napd_lut_head=%s\n",
	       opt.chip, opt.i2c_bus, opt.calib_part, opt.calib_status,
	       (unsigned int)opt.calib_bytes, opt.calib_busy ? 1U : 0U,
	       opt.a2_page, opt.a2_status, opt.apd_lut_head);
	if (opt.valid_ddm) {
		printf("temp_c=%.2f\nvcc_v=%.3f\ntx_bias_ma=%.2f\n"
		       "tx_power_dbm=%.2f\nrx_power_dbm=%.2f\n",
		       opt.temp_c, opt.vcc_v, opt.tx_bias_ma,
		       opt.tx_power_dbm, opt.rx_power_dbm);
	}
	return 0;
}

static int cmd_factory(bool refresh)
{
	struct zte_factory_info fac;
	int ret = zte_load_factory_info(&fac, refresh);

	if (ret < 0) {
		fprintf(stderr, "zte-ponctl: factory parameter partition unavailable (%s)\n",
			strerror(-ret));
		return 1;
	}
	printf("param_partition=%s\nmodel=%s\nhw_ver=%s\nsn=%s\nvendor_id=%s\n"
	       "vssn=%s\nmac=%s\nregid=%s\nloid=%s\nhas_loid_password=%u\n",
	       fac.param_part, fac.model, fac.hw_ver, fac.sn, fac.vendor_id,
	       fac.vssn, fac.mac, fac.regid[0] ? "***SET***" : "",
	       fac.loid, fac.loid_passwd[0] ? 1U : 0U);
	zte_secure_zero(&fac, sizeof(fac));
	return 0;
}

static void mac_add_offset(const uint8_t base[6], uint32_t offset, uint8_t out[6])
{
	uint32_t nic = ((uint32_t)base[3] << 16) |
		       ((uint32_t)base[4] << 8) |
		       (uint32_t)base[5];

	nic = (nic + offset) & 0x00ffffffU;
	out[0] = base[0];
	out[1] = base[1];
	out[2] = base[2];
	out[3] = (uint8_t)((nic >> 16) & 0xffU);
	out[4] = (uint8_t)((nic >> 8) & 0xffU);
	out[5] = (uint8_t)(nic & 0xffU);
}

static bool netdev_driver_is(const char *ifname, const char * const *allowed,
			     size_t n_allowed)
{
	char path[300], link_buf[256];
	const char *base_name;
	ssize_t n;
	size_t idx;

	snprintf(path, sizeof(path), "/sys/class/net/%s/device/driver", ifname);
	n = readlink(path, link_buf, sizeof(link_buf) - 1);
	if (n <= 0)
		return false;
	link_buf[n] = '\0';
	base_name = strrchr(link_buf, '/');
	base_name = base_name ? base_name + 1 : link_buf;
	for (idx = 0; idx < n_allowed; idx++) {
		if (strcmp(base_name, allowed[idx]) == 0)
			return true;
	}
	return false;
}

static bool find_pon_netdev_name(char *out, size_t out_sz)
{
	static const char * const pon_drvs[] = { "zx279133-pon" };
	DIR *drv_dir;
	struct dirent *ent;

	out[0] = '\0';
	drv_dir = opendir("/sys/bus/platform/drivers/zx279133-pon");
	if (drv_dir) {
		while ((ent = readdir(drv_dir)) != NULL) {
			char net_path[320];
			DIR *net_dir;
			struct dirent *nent;

			if (ent->d_name[0] == '.')
				continue;
			snprintf(net_path, sizeof(net_path),
				 "/sys/bus/platform/drivers/zx279133-pon/%s/net",
				 ent->d_name);
			net_dir = opendir(net_path);
			if (!net_dir)
				continue;
			while ((nent = readdir(net_dir)) != NULL) {
				if (nent->d_name[0] == '.' ||
				    strlen(nent->d_name) >= out_sz)
					continue;
				snprintf(out, out_sz, "%.*s",
					 (int)(out_sz - 1), nent->d_name);
				closedir(net_dir);
				closedir(drv_dir);
				return true;
			}
			closedir(net_dir);
		}
		closedir(drv_dir);
	}
	if (netdev_driver_is("pon", pon_drvs, 1)) {
		snprintf(out, out_sz, "pon");
		return true;
	}
	return false;
}

static int parse_lan_index(const char *ifname)
{
	const char *p;
	unsigned int val = 0;

	if (strncmp(ifname, "lan", 3) != 0)
		return -1;
	p = ifname + 3;
	if (!*p || *p == '0')
		return -1;
	while (*p) {
		if (!isdigit((unsigned char)*p))
			return -1;
		val = val * 10U + (unsigned int)(*p - '0');
		if (val > 15U)
			return -1;
		p++;
	}
	return (int)val;
}

static int set_iface_mac(int sock, const char *ifname, const uint8_t mac[6],
			 bool *changed)
{
	if (changed)
		*changed = false;
#ifdef __linux__
	{
		struct ifreq ifr;

		memset(&ifr, 0, sizeof(ifr));
		snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
		if (ioctl(sock, SIOCGIFHWADDR, &ifr) == 0 &&
		    memcmp(ifr.ifr_hwaddr.sa_data, mac, 6) == 0)
			return 0;

		memset(&ifr, 0, sizeof(ifr));
		snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
		ifr.ifr_hwaddr.sa_family = ARPHRD_ETHER;
		memcpy(ifr.ifr_hwaddr.sa_data, mac, 6);
		if (ioctl(sock, SIOCSIFHWADDR, &ifr) < 0)
			return -errno;
		if (changed)
			*changed = true;
		return 0;
	}
#else
	(void)sock;
	(void)ifname;
	(void)mac;
	return -EOPNOTSUPP;
#endif
}

static int apply_pon_netdev_mac(const struct zte_factory_info *fac,
				const struct zte_uci_cfg *ucfg,
				bool quiet_missing)
{
	uint8_t mac[6];
	char pon_name[32];
	bool has_mac = false, chg = false;
	int sock, ret;

	if (ucfg && ucfg->pon_mac_set) {
		memcpy(mac, ucfg->pon_mac_bytes, 6U);
		has_mac = true;
	} else if (fac && fac->valid && zte_parse_mac_str(fac->mac, mac)) {
		has_mac = true;
	}
	if (!has_mac)
		return 0;

	if (!find_pon_netdev_name(pon_name, sizeof(pon_name))) {
		if (ucfg && ucfg->netdev[0]) {
			char sys_path[64];
			struct stat sb;

			snprintf(sys_path, sizeof(sys_path), "/sys/class/net/%s",
				 ucfg->netdev);
			if (stat(sys_path, &sb) == 0) {
				snprintf(pon_name, sizeof(pon_name), "%s",
					 ucfg->netdev);
			} else {
				return quiet_missing ? 0 : -ENODEV;
			}
		} else {
			return quiet_missing ? 0 : -ENODEV;
		}
	}

	sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock < 0)
		return -errno;
	ret = set_iface_mac(sock, pon_name, mac, &chg);
	close(sock);
	if (ret < 0 && !quiet_missing) {
		fprintf(stderr, "zte-ponctl: set %s MAC failed: %s\n",
			pon_name, strerror(-ret));
	}
	return ret;
}

static bool mac_in_list(const uint8_t cand[6], const uint8_t list[][6],
			size_t count)
{
	size_t i;

	for (i = 0; i < count; i++) {
		if (memcmp(cand, list[i], 6U) == 0)
			return true;
	}
	return false;
}

static int cmd_apply_mac(const char *pon_cfg_path, bool refresh)
{
	static const char * const lan_drvs[] = {
		"zx279133-eth", "zx279133-sg351-ge"
	};
	struct zte_factory_info fac;
	struct zte_uci_cfg ucfg;
	uint8_t base[6] = { 0 }, mac[6];
	uint8_t used_macs[32][6];
	size_t used_cnt = 0;
	bool has_base;
	char pon_name[32] = { 0 };
	char lan_names[16][32];
	char extra_names[8][32];
	uint32_t spare_off;
	int ret, sock, idx, max_lan_idx = 0, extra_cnt = 0, applied = 0, errors = 0;
	DIR *net_dir;
	struct dirent *ent;

	ret = zte_load_factory_info(&fac, refresh);
	has_base = (ret == 0 && zte_parse_mac_str(fac.mac, base));
	(void)zte_load_uci_cfg(pon_cfg_path, "/etc/config/zte-pon",
			       has_base ? &fac : NULL, &ucfg);

	if (!has_base && !ucfg.pon_mac_set) {
		fprintf(stderr,
			"zte-ponctl: valid factory MAC unavailable in parameter tags (%s)\n",
			ret < 0 ? strerror(-ret) : "invalid MAC");
		zte_secure_zero(&fac, sizeof(fac));
		zte_secure_zero(&ucfg, sizeof(ucfg));
		return 1;
	}
	zte_secure_zero(&fac, sizeof(fac));

	sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock < 0) {
		fprintf(stderr, "zte-ponctl: socket failed: %s\n", strerror(errno));
		zte_secure_zero(&ucfg, sizeof(ucfg));
		return 1;
	}

	if (has_base)
		printf("base=%02x:%02x:%02x:%02x:%02x:%02x",
		       base[0], base[1], base[2], base[3], base[4], base[5]);
	else
		printf("base=none");

	if (find_pon_netdev_name(pon_name, sizeof(pon_name))) {
		bool chg = false;
		bool custom_pon = ucfg.pon_mac_set;

		if (custom_pon)
			memcpy(mac, ucfg.pon_mac_bytes, 6U);
		else
			mac_add_offset(base, 0, mac);
		if (used_cnt < sizeof(used_macs) / sizeof(used_macs[0]))
			memcpy(used_macs[used_cnt++], mac, 6U);
		ret = set_iface_mac(sock, pon_name, mac, &chg);
		if (ret == 0) {
			printf(" %s=%02x:%02x:%02x:%02x:%02x:%02x%s",
			       pon_name, mac[0], mac[1], mac[2],
			       mac[3], mac[4], mac[5],
			       custom_pon ? "(custom)" : "");
			applied++;
		} else {
			fprintf(stderr, "\nzte-ponctl: set %s MAC failed: %s\n",
				pon_name, strerror(-ret));
			errors++;
		}
	} else if (ucfg.pon_mac_set &&
		   used_cnt < sizeof(used_macs) / sizeof(used_macs[0])) {
		memcpy(used_macs[used_cnt++], ucfg.pon_mac_bytes, 6U);
	}

	memset(lan_names, 0, sizeof(lan_names));
	memset(extra_names, 0, sizeof(extra_names));
	if (has_base) {
		net_dir = opendir("/sys/class/net");
		if (net_dir) {
			while ((ent = readdir(net_dir)) != NULL) {
				if (ent->d_name[0] == '.' ||
				    strchr(ent->d_name, '.') != NULL)
					continue;
				if (pon_name[0] &&
				    strcmp(ent->d_name, pon_name) == 0)
					continue;
				if (!netdev_driver_is(ent->d_name, lan_drvs,
						      sizeof(lan_drvs) / sizeof(lan_drvs[0])))
					continue;
				idx = parse_lan_index(ent->d_name);
				if (idx >= 1 && idx < 16) {
					snprintf(lan_names[idx],
						 sizeof(lan_names[idx]),
						 "lan%d", idx);
					if (idx > max_lan_idx)
						max_lan_idx = idx;
				} else if (extra_cnt < 8) {
					int pos = extra_cnt;

					while (pos > 0 &&
					       strcmp(ent->d_name,
						      extra_names[pos - 1]) < 0) {
						memcpy(extra_names[pos],
						       extra_names[pos - 1],
						       sizeof(extra_names[0]));
						pos--;
					}
					snprintf(extra_names[pos],
						 sizeof(extra_names[pos]),
						 "%.31s", ent->d_name);
					extra_cnt++;
				}
			}
			closedir(net_dir);
		}
	}

	spare_off = (uint32_t)(max_lan_idx + extra_cnt + 1);
	if (spare_off <= 8U)
		spare_off = 9U;

	for (idx = 1; idx < 16; idx++) {
		bool chg = false;

		if (!lan_names[idx][0])
			continue;
		mac_add_offset(base, (uint32_t)idx, mac);
		while (mac_in_list(mac, used_macs, used_cnt))
			mac_add_offset(base, spare_off++, mac);
		if (used_cnt < sizeof(used_macs) / sizeof(used_macs[0]))
			memcpy(used_macs[used_cnt++], mac, 6U);
		ret = set_iface_mac(sock, lan_names[idx], mac, &chg);
		if (ret == 0) {
			printf(" %s=%02x:%02x:%02x:%02x:%02x:%02x",
			       lan_names[idx], mac[0], mac[1], mac[2],
			       mac[3], mac[4], mac[5]);
			applied++;
		} else {
			fprintf(stderr, "\nzte-ponctl: set %s MAC failed: %s\n",
				lan_names[idx], strerror(-ret));
			errors++;
		}
	}

	for (idx = 0; idx < extra_cnt; idx++) {
		bool chg = false;
		uint32_t off = (uint32_t)(max_lan_idx + 1 + idx);

		mac_add_offset(base, off, mac);
		while (mac_in_list(mac, used_macs, used_cnt))
			mac_add_offset(base, spare_off++, mac);
		if (used_cnt < sizeof(used_macs) / sizeof(used_macs[0]))
			memcpy(used_macs[used_cnt++], mac, 6U);
		ret = set_iface_mac(sock, extra_names[idx], mac, &chg);
		if (ret == 0) {
			printf(" %s=%02x:%02x:%02x:%02x:%02x:%02x",
			       extra_names[idx], mac[0], mac[1], mac[2],
			       mac[3], mac[4], mac[5]);
			applied++;
		} else {
			fprintf(stderr, "\nzte-ponctl: set %s MAC failed: %s\n",
				extra_names[idx], strerror(-ret));
			errors++;
		}
	}

	if (has_base) {
		uint8_t br_mac[6];
		uint32_t br_off = 8U;

		do {
			mac_add_offset(base, br_off++, br_mac);
			br_mac[0] = (uint8_t)((br_mac[0] | 0x02U) & 0xfeU);
		} while (mac_in_list(br_mac, used_macs, used_cnt));
		printf(" br_lan_la=%02x:%02x:%02x:%02x:%02x:%02x",
		       br_mac[0], br_mac[1], br_mac[2],
		       br_mac[3], br_mac[4], br_mac[5]);
	}

	printf("\n");
	close(sock);
	zte_secure_zero(&ucfg, sizeof(ucfg));
	if (applied == 0 && errors == 0) {
		fprintf(stderr, "zte-ponctl: no PON/LAN interfaces found\n");
		return 1;
	}
	return errors ? 1 : 0;
}

static int run_uci_cmd(char *const argv[])
{
	pid_t pid = fork();
	int st = 0;

	if (pid < 0)
		return -1;
	if (pid == 0) {
		int nullfd = open("/dev/null", O_WRONLY);

		if (nullfd >= 0) {
			(void)dup2(nullfd, STDOUT_FILENO);
			(void)dup2(nullfd, STDERR_FILENO);
			close(nullfd);
		}
		execvp("uci", argv);
		_exit(127);
	}
	if (waitpid(pid, &st, 0) < 0)
		return -1;
	return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

static void persist_uci_pon_opt(const char *uci_key, const char *val)
{
	char expr[160];
	char *ensure_argv[] = { "uci", "-q", "set", "pon.main=pon", NULL };
	char *set_argv[] = { "uci", "-q", "set", expr, NULL };
	char *commit_argv[] = { "uci", "-q", "commit", "pon", NULL };

	snprintf(expr, sizeof(expr), "pon.main.%s=%s", uci_key, val ? val : "");
	(void)run_uci_cmd(ensure_argv);
	(void)run_uci_cmd(set_argv);
	(void)run_uci_cmd(commit_argv);
	zte_secure_zero(expr, sizeof(expr));
}

static int cmd_cred_update(const char *dev_path, const char *pon_cfg_path,
			   const char *sock_path, const char *field,
			   const char *new_val)
{
	struct zte_factory_info fac;
	struct zte_uci_cfg ucfg;
	struct zte_pon_info info;
	struct zte_pon_config kcfg;
	const char *uci_key = NULL;
	bool need_rereg = false;
	int fd, rc;

	if (!strcmp(field, "mac") || !strcmp(field, "pon-mac") ||
	    !strcmp(field, "macaddr")) {
		char pon_name[32], sys_path[64], cur_mac[32] = { 0 };
		uint8_t mac[6];
		char norm_mac[24] = { 0 };

		(void)zte_load_factory_info(&fac, false);
		(void)zte_load_uci_cfg(pon_cfg_path, "/etc/config/zte-pon",
				       &fac, &ucfg);
		if (!new_val) {
			if (find_pon_netdev_name(pon_name, sizeof(pon_name))) {
				snprintf(sys_path, sizeof(sys_path),
					 "/sys/class/net/%s/address", pon_name);
				(void)read_first_line(sys_path, cur_mac,
						      sizeof(cur_mac));
			}
			printf("%s\n",
			       cur_mac[0] ? cur_mac :
			       (ucfg.pon_mac_set ? ucfg.pon_mac :
				(fac.mac[0] ? fac.mac : "-")));
			zte_secure_zero(&fac, sizeof(fac));
			zte_secure_zero(&ucfg, sizeof(ucfg));
			return 0;
		}
		if (!new_val[0] || !strcasecmp(new_val, "factory") ||
		    !strcasecmp(new_val, "default") || !strcasecmp(new_val, "auto")) {
			persist_uci_pon_opt("macaddr", "");
			ucfg.pon_mac_set = false;
			ucfg.pon_mac[0] = '\0';
		} else {
			if (!zte_parse_mac_str(new_val, mac)) {
				fprintf(stderr,
					"zte-ponctl: invalid unicast MAC '%s'\n",
					new_val);
				zte_secure_zero(&fac, sizeof(fac));
				zte_secure_zero(&ucfg, sizeof(ucfg));
				return 1;
			}
			snprintf(norm_mac, sizeof(norm_mac),
				 "%02x:%02x:%02x:%02x:%02x:%02x",
				 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
			persist_uci_pon_opt("macaddr", norm_mac);
			memcpy(ucfg.pon_mac_bytes, mac, 6U);
			snprintf(ucfg.pon_mac, sizeof(ucfg.pon_mac), "%s", norm_mac);
			ucfg.pon_mac_set = true;
		}
		rc = apply_pon_netdev_mac(&fac, &ucfg, false);
		if (rc == 0)
			notify_pond_reload(sock_path);
		zte_secure_zero(&fac, sizeof(fac));
		zte_secure_zero(&ucfg, sizeof(ucfg));
		return rc == 0 ? 0 : 1;
	}

	if (!new_val) {
		fd = open_pon_rdonly(dev_path, &info);
		if (fd < 0)
			return 1;
		close(fd);
		if (!strcmp(field, "sn"))
			printf("%s\n", info.sn);
		else if (!strcmp(field, "loid"))
			printf("%s\n", info.loid);
		else
			printf("configured\n");
		return 0;
	}

	if (!strcmp(field, "sn")) {
		uint8_t sn8[8];

		if (new_val[0] && !zte_parse_sn_8b(new_val, sn8)) {
			fprintf(stderr,
				"zte-ponctl: invalid SN '%s' (expect 12-char ASCII+Hex or 16-char Hex)\n",
				new_val);
			return 1;
		}
		uci_key = "serial_number";
		need_rereg = true;
	} else if (!strcmp(field, "loid")) {
		uci_key = "loid";
		need_rereg = true;
	} else if (!strcmp(field, "loid-password")) {
		uci_key = "loid_password";
		need_rereg = true;
	} else if (!strcmp(field, "regid")) {
		uci_key = "registration_id";
		need_rereg = true;
	}

	/* Persist to unified /etc/config/pon first so SSH and LuCI stay 100% in sync */
	if (uci_key)
		persist_uci_pon_opt(uci_key, new_val);

	(void)zte_load_factory_info(&fac, false);
	(void)zte_load_uci_cfg(pon_cfg_path, "/etc/config/zte-pon", &fac, &ucfg);
	memset(&kcfg, 0, sizeof(kcfg));
	kcfg.flags = ZTE_PON_CFG_F_SET_CRED;
	if (need_rereg)
		kcfg.flags |= ZTE_PON_CFG_F_REREGISTER;
	snprintf(kcfg.sn, sizeof(kcfg.sn), "%s", ucfg.sn);
	snprintf(kcfg.loid, sizeof(kcfg.loid), "%s", ucfg.loid);
	snprintf(kcfg.loid_passwd, sizeof(kcfg.loid_passwd), "%s", ucfg.loid_passwd);
	snprintf(kcfg.regid, sizeof(kcfg.regid), "%s", ucfg.regid);

	if (!strcmp(field, "sn"))
		snprintf(kcfg.sn, sizeof(kcfg.sn), "%s", new_val);
	else if (!strcmp(field, "loid"))
		snprintf(kcfg.loid, sizeof(kcfg.loid), "%s", new_val);
	else if (!strcmp(field, "loid-password"))
		snprintf(kcfg.loid_passwd, sizeof(kcfg.loid_passwd), "%s", new_val);
	else if (!strcmp(field, "regid"))
		snprintf(kcfg.regid, sizeof(kcfg.regid), "%s", new_val);

	rc = send_kernel_cfg(dev_path, &kcfg);
	if (rc == 0)
		notify_pond_reload(sock_path);
	zte_secure_zero(&kcfg, sizeof(kcfg));
	zte_secure_zero(&fac, sizeof(fac));
	zte_secure_zero(&ucfg, sizeof(ucfg));
	return rc;
}

static int cmd_watch(const char *dev_path, int secs)
{
	int s;

	printf("%-4s %-16s %-6s %-13s %-13s %-10s %-5s\n",
	       "SEC", "STATE", "ONU_ID", "PLOAM_RX/TX", "OMCI_RX/TX", "UGEM_PKT", "READY");
	for (s = 0; s < secs; s++) {
		struct zte_pon_info info;
		int fd = open_pon_rdonly(dev_path, &info);

		if (fd < 0)
			return 1;
		close(fd);
		printf("%-4d %-16s %-6u %6u/%-6u %6u/%-6u %-10u %-5u\n",
		       s + 1,
		       zte_onu_state_str(info.onu_state, info.pon_mode),
		       (unsigned int)info.onu_id,
		       (unsigned int)info.ploam_rx_cnt,
		       (unsigned int)info.ploam_tx_cnt,
		       (unsigned int)info.omci_rx_cnt,
		       (unsigned int)info.omci_tx_cnt,
		       (unsigned int)info.ugem_omcc_tx_pkts,
		       (unsigned int)info.service_ready);
		fflush(stdout);
		if (s + 1 < secs)
			sleep(1);
	}
	return 0;
}

static uint32_t ieee_crc32_le(const uint8_t *buf, size_t len)
{
	uint32_t crc = 0xffffffffU;
	size_t i;
	int b;

	for (i = 0; i < len; i++) {
		crc ^= (uint32_t)buf[i];
		for (b = 0; b < 8; b++)
			crc = (crc & 1U) ? ((crc >> 1) ^ 0xedb88320U) : (crc >> 1);
	}
	return ~crc;
}

/*
 * Exact GN28L96.ko (f7005mv3/rootfs/kmodule/GN28L96.ko .rodata+0x010..0x390)
 * per-page write predicates (true = write byte, false = skip read-only/live):
 *  - A2_lower_mask   (Page 0x00, 0x00..0x7f): 104 B
 *  - A2_upper_mask   (Page 0x00, 0x80..0xff): 124 B
 *  - A2_table80_mask (Page 0x80, 0x80..0xff): 128 B (+ 0xa1 = 0x00)
 *  - A2_table81_mask (Page 0x81, 0x80..0xff): 113 B
 *  - A2_table82_mask (Page 0x82, 0x80..0xff): 128 B
 *  - A2_table83_mask (Page 0x83, 0x80..0xff):  96 B (odd 0x81..0xbf + 0xc0..0xff)
 *  - A2_table84_mask (Page 0x84, 0x80..0xff):  64 B (even 0x80..0xfe, >> 2)
 *  - A2_table85_mask (Page 0x85, 0x80..0xff):  64 B (even 0x80..0xbe, even 0xc0..0xfe >> 1)
 *  - A2_table86_mask (Page 0x86, 0x80..0xff):  32 B (even 0x80..0xbe, >> 5)
 */
static bool gn28l96_lower_writable(uint8_t reg)
{
	if (reg >= 0x80U)
		return false;
	if ((reg >= 0x5cU && reg <= 0x5eU) ||
	    (reg >= 0x60U && reg <= 0x6dU) ||
	    reg == 0x72U || reg == 0x77U || reg >= 0x7bU)
		return false;
	return true;
}

static bool gn28l96_upper_writable(uint8_t reg)
{
	return reg >= 0x80U &&
	       reg != 0xfaU && reg != 0xfbU &&
	       reg != 0xfeU && reg != 0xffU;
}

static bool gn28l96_page81_writable(uint8_t reg)
{
	if (reg < 0x84U)
		return false;
	if (reg == 0x88U ||
	    (reg >= 0x95U && reg <= 0x97U) ||
	    reg == 0xb8U ||
	    reg == 0xf6U || reg == 0xf7U ||
	    reg == 0xfaU || reg == 0xfbU ||
	    reg == 0xfeU || reg == 0xffU)
		return false;
	return true;
}

static unsigned int gn28l96_count_a2_writes(void)
{
	unsigned int n = 128U + 96U + 64U + 64U + 32U + 128U + 1U;
	int r;

	for (r = 0x00; r <= 0x7f; r++)
		if (gn28l96_lower_writable((uint8_t)r))
			n++;
	for (r = 0x80; r <= 0xff; r++) {
		if (gn28l96_page81_writable((uint8_t)r))
			n++;
		if (gn28l96_upper_writable((uint8_t)r))
			n++;
	}
	return n;
}

/*
 * Exact GN28L95.ko (g7615-ct/kmodule/GN28L95.ko .rodata+0x1c8 & +0x2d8)
 * non-zero write masks for init_GN25L95() @ 0x24f8:
 *  - Tables 4, 5, 6 (128 B each), 7 (64 odd B), 8 (64 odd B), 9 (6 B),
 *    10 (32 odd B at 0xc1..0xff)
 *  - A2 Lower (Page 0x02, 0x00..0x7f, 104 B; saves/clears/restores 0xc4,
 *    masks reg 0x6e with 0x40)
 *  - A2 Table 2 (Page 0x02, 0x80..0xff, 102 B)
 *  - Commit: 0x51:0x94 = 0x45, 200 ms 0x6e BIT(6) pulse, Page 0x02 0x88 = 0x6a.
 * Total A2 writes (excluding optional A0 EEPROM): 756 B.
 */
static const uint8_t gn28l95_a2_lower_mask[128] = {
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0xff,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x6b,
	0xff, 0xc0, 0xf0, 0xff, 0xff, 0xc0, 0x00, 0x00,
	0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static const uint8_t gn28l95_table2_mask[128] = {
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0xff, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0x00, 0xff, 0xff, 0xc0,
	0xff, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0xff,
	0xff, 0xff, 0x0f, 0xff, 0xff, 0xff, 0xff, 0x7f,
	0xff, 0xff, 0xff, 0xff, 0x80, 0xff, 0x0f, 0x0f,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xff, 0x00, 0x8d, 0xff, 0xff, 0xff, 0xff, 0xe7,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff,
};

static bool str_contains_ci(const char *hay, const char *needle)
{
	size_t nlen;

	if (!hay || !needle || !*needle)
		return false;
	nlen = strlen(needle);
	for (; *hay; hay++) {
		size_t i;

		for (i = 0; i < nlen; i++) {
			unsigned char a = (unsigned char)hay[i];
			unsigned char b = (unsigned char)needle[i];

			if (!a || tolower(a) != tolower(b))
				break;
		}
		if (i == nlen)
			return true;
	}
	return false;
}

static bool is_gn28l95_blob(const char *blob_path, const uint8_t blob[1024])
{
	const char *base = strrchr(blob_path, '/');

	base = base ? (base + 1) : blob_path;
	if (str_contains_ci(base, "gn28l95") ||
	    str_contains_ci(base, "gn25l95"))
		return true;
	if (memcmp(&blob[0x28], "GN28L95", 7U) == 0 ||
	    memcmp(&blob[0x28], "GN25L95", 7U) == 0)
		return true;
	return false;
}

static unsigned int gn28l95_count_a2_writes(void)
{
	unsigned int n = 128U + 128U + 128U + 64U + 64U + 6U + 32U;
	int i;

	for (i = 0; i < 128; i++) {
		if (gn28l95_a2_lower_mask[i])
			n++;
		if (gn28l95_table2_mask[i])
			n++;
	}
	return n;
}

#ifdef __linux__
static int i2c_write_reg_delay(int fd, uint16_t addr, uint8_t reg,
			       uint8_t val, useconds_t delay_us)
{
	uint8_t buf[2] = { reg, val };
	struct i2c_msg msg = {
		.addr = addr,
		.flags = 0,
		.len = sizeof(buf),
		.buf = buf,
	};
	struct i2c_rdwr_ioctl_data rdwr = {
		.msgs = &msg,
		.nmsgs = 1,
	};
	int attempt;

	for (attempt = 0; attempt < 3; attempt++) {
		if (ioctl(fd, I2C_RDWR, &rdwr) >= 0) {
			if (delay_us > 0)
				usleep(delay_us);
			return 0;
		}
		usleep(1000);
	}
	return -errno;
}

static int gn28l96_select_page(int fd, uint8_t page, useconds_t settle_us)
{
	return i2c_write_reg_delay(fd, 0x51U, 0x7fU, page, settle_us);
}

static void gn28l96_detect_chip_name(int fd, char *out, size_t out_sz)
{
	uint8_t raw[8] = { 0 };
	size_t i, pos = 0;

	snprintf(out, out_sz, "GN28L96");
	if (gn28l96_select_page(fd, 0xffU, 5000U) != 0)
		return;
	if (i2c_reg_read(fd, 0x51U, 0x80U, raw, 7U) != 0)
		return;

	for (i = 0; i < 7U && pos + 1U < out_sz; i++) {
		if (raw[i] >= 0x21U && raw[i] <= 0x7eU)
			out[pos++] = (char)raw[i];
	}
	if (pos >= 5U)
		out[pos] = '\0';
}
#endif

/*
 * Program F7005MV3 / homologous Semtech GN28L96 / GN28L97 / GN25L95 binary
 * BOSA calibration image per OEM GN28L96.ko (init_GN25L95 @ 0x149c):
 *  - Accepts 1,028 B (1,024 B payload + IEEE 802.3 CRC32_LE) or 1,024 B
 *    default fallback (bobdefault_*.bin / BOB_GN28L96_*.bin).
 *  - Tolerates 0x50 NACK on EEPROM-less GN28L96/GN28L97 BOSAs.
 *  - Unpacks Pages 0x82..0x86 LUTs, A2 Lower, Page 0x81, Page 0x80 (+0xa1=0),
 *    and Page 0x00 Upper in exact OEM sequence with 200 ms 0x6e BIT(6) pulse,
 *    0x81:0x88=0x6a calibration marker, and 0x81:0x8d=0x01 MCU enable.
 */
static void fill_bin_calib_res(struct zte_pon_bin_calib_res *res,
			       const char *chip, bool already, uint32_t wrote,
			       const uint8_t apd_head[4],
			       const uint8_t a2_60[10])
{
	if (!res)
		return;
	memset(res, 0, sizeof(*res));
	snprintf(res->chip, sizeof(res->chip), "%s",
		 chip && *chip ? chip : "GN28L96");
	res->already_calibrated = already;
	res->wrote = wrote;
	if (apd_head)
		memcpy(res->apd_head, apd_head, 4U);
	if (a2_60)
		memcpy(res->a2_60, a2_60, 10U);
}

static int cmd_calibrate_bin_ex(const char *blob_path, int bus, bool force,
				struct zte_pon_bin_calib_res *res_out)
{
	uint8_t blob[1029];
	uint32_t expected_crc = 0, actual_crc;
	FILE *fp;
	size_t nread;

	if (res_out)
		memset(res_out, 0, sizeof(*res_out));

	if (!blob_path || !*blob_path) {
		fprintf(stderr, "zte-ponctl: calibrate-bin requires <blob_path> [bus]\n");
		return 1;
	}
	if (bus < 0)
		bus = zte_find_pon_i2c_bus();
	if (bus < 0)
		bus = 0;

	fp = fopen(blob_path, "rb");
	if (!fp) {
		fprintf(stderr, "zte-ponctl: cannot open %s: %s\n",
			blob_path, strerror(errno));
		return 1;
	}
	nread = fread(blob, 1, sizeof(blob), fp);
	fclose(fp);
	if (nread != 1028U && nread != 1024U) {
		fprintf(stderr,
			"zte-ponctl: invalid BOSA blob size %zu (expected 1028 or 1024)\n",
			nread);
		return 1;
	}

	actual_crc = ieee_crc32_le(blob, 1024U);
	if (nread == 1028U) {
		expected_crc = (uint32_t)blob[1024] |
			       ((uint32_t)blob[1025] << 8) |
			       ((uint32_t)blob[1026] << 16) |
			       ((uint32_t)blob[1027] << 24);
		if (actual_crc != expected_crc) {
			fprintf(stderr,
				"zte-ponctl: BOSA blob CRC32 mismatch (got 0x%08x, expected 0x%08x)\n",
				actual_crc, expected_crc);
			return 1;
		}
	}

	if (is_gn28l95_blob(blob_path, blob)) {
#ifdef __linux__
		char i2c_dev[32];
		int fd, ret = 0, r;
		unsigned int wrote = 0;
		bool a0_present = false;
		uint8_t marker = 0, probe_a0 = 0, saved_c4 = 0;
		uint8_t a2_60[10] = { 0 };
		uint8_t apd_head[4] = { 0 };

		snprintf(i2c_dev, sizeof(i2c_dev), "/dev/i2c-%d", bus);
		fd = open(i2c_dev, O_RDWR | O_CLOEXEC);
		if (fd < 0) {
			fprintf(stderr, "zte-ponctl: open %s failed: %s\n",
				i2c_dev, strerror(errno));
			return 1;
		}

		/* Unlock GN28L95 password registers (0x7b..0x7e = 0xff) */
		for (r = 0x7b; r <= 0x7e && !ret; r++)
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)r,
						  0xffU, 3000U);

		/* Idempotency guard: Page 0x02 reg 0x88 == 0x6a */
		if (!ret && !force &&
		    gn28l96_select_page(fd, 0x02U, 5000U) == 0 &&
		    i2c_reg_read(fd, 0x51U, 0x88U, &marker, 1U) == 0 &&
		    marker == 0x6aU) {
			if (gn28l96_select_page(fd, 0x06U, 5000U) == 0)
				(void)i2c_reg_read(fd, 0x51U, 0xc0U,
						   apd_head, sizeof(apd_head));
			(void)gn28l96_select_page(fd, 0x02U, 5000U);
			(void)i2c_reg_read(fd, 0x51U, 0x60U, a2_60, sizeof(a2_60));
			close(fd);
			fill_bin_calib_res(res_out, "GN28L95", true,
					   gn28l95_count_a2_writes(),
					   apd_head, a2_60);
			printf("calib_status=already_calibrated\ncalib_bus=%d\n"
			       "calib_chip=GN28L95\ncalib_crc32=0x%08x\ncalib_bytes=%u\n"
			       "apd_lut_head=0x%02x 0x%02x 0x%02x 0x%02x\n"
			       "calib_a2_60=0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x\n",
			       bus, actual_crc, gn28l95_count_a2_writes(),
			       apd_head[0], apd_head[1], apd_head[2], apd_head[3],
			       a2_60[0], a2_60[1], a2_60[2], a2_60[3], a2_60[4],
			       a2_60[5], a2_60[6], a2_60[7], a2_60[8], a2_60[9]);
			return 0;
		}

		/* 1. Optional A0h (0x50:0x00..0xff); skip NACK on EEPROM-less BOSA */
		if (!ret && i2c_reg_read(fd, 0x50U, 0x00U, &probe_a0, 1U) == 0) {
			a0_present = true;
			for (r = 0; r < 256 && !ret; r++) {
				ret = i2c_write_reg_delay(fd, 0x50U, (uint8_t)r,
							  blob[r], 10000U);
				if (!ret)
					wrote++;
			}
		}

		/* 2. Table 0x04 (128 B <- blob[0x280..0x2ff], all 0xff) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x04U, 5000U);
		for (r = 0; r < 128 && !ret; r++) {
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)(0x80 + r),
						  blob[0x280 + r], 3000U);
			if (!ret)
				wrote++;
		}

		/* 3. Table 0x05 (128 B <- blob[0x300..0x37f], mask {ff,c0} all non-zero) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x05U, 5000U);
		for (r = 0; r < 128 && !ret; r++) {
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)(0x80 + r),
						  blob[0x300 + r], 3000U);
			if (!ret)
				wrote++;
		}

		/* 4. Table 0x06 (128 B <- blob[0x380..0x3ff], all non-zero) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x06U, 5000U);
		for (r = 0; r < 128 && !ret; r++) {
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)(0x80 + r),
						  blob[0x380 + r], 3000U);
			if (!ret)
				wrote++;
		}
		if (!ret)
			(void)i2c_reg_read(fd, 0x51U, 0xc0U,
					   apd_head, sizeof(apd_head));

		/* 5. Table 0x07 (64 odd B <- blob[0x300 + r], mask {00,3f}) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x07U, 5000U);
		for (r = 1; r < 128 && !ret; r += 2) {
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)(0x80 + r),
						  blob[0x300 + r], 3000U);
			if (!ret)
				wrote++;
		}

		/* 6. Table 0x08 (64 odd B <- blob[0x280 + r], mask {00,3f}) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x08U, 5000U);
		for (r = 1; r < 128 && !ret; r += 2) {
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)(0x80 + r),
						  blob[0x280 + r], 3000U);
			if (!ret)
				wrote++;
		}

		/* 7. Table 0x09 (6 B <- blob[0x238..0x23d]) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x09U, 5000U);
		for (r = 0; r < 6 && !ret; r++) {
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)(0x80 + r),
						  blob[0x238 + r], 3000U);
			if (!ret)
				wrote++;
		}

		/* 8. Table 0x0a (32 odd B at 0xc1..0xff <- blob[0x380 + r]) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x0aU, 5000U);
		for (r = 65; r < 128 && !ret; r += 2) {
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)(0x80 + r),
						  blob[0x380 + r], 3000U);
			if (!ret)
				wrote++;
		}

		/* 9. A2 Lower (Page 0x02, save/clear/restore 0xc4, 104 B) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x02U, 5000U);
		if (!ret) {
			(void)i2c_reg_read(fd, 0x51U, 0xc4U, &saved_c4, 1U);
			usleep(5000U);
			ret = i2c_write_reg_delay(fd, 0x51U, 0xc4U, 0x00U, 3000U);
		}
		for (r = 0x00; r <= 0x7f && !ret; r++) {
			uint8_t v = blob[0x100 + r];

			if (!gn28l95_a2_lower_mask[r])
				continue;
			if (r == 0x6e)
				v &= 0x40U;
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)r, v, 3000U);
			if (!ret)
				wrote++;
		}
		if (!ret)
			ret = i2c_write_reg_delay(fd, 0x51U, 0xc4U, saved_c4, 3000U);

		/* 10. Table 0x02 (Page 0x02, 0x80..0xff <- blob[0x200..0x27f], 102 B) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x02U, 5000U);
		for (r = 0; r < 128 && !ret; r++) {
			if (!gn28l95_table2_mask[r])
				continue;
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)(0x80 + r),
						  blob[0x200 + r], 3000U);
			if (!ret)
				wrote++;
		}

		/* 11. OEM post-calibration commit: 0x94=0x45, 200 ms 0x6e BIT(6), 0x02:0x88=0x6a */
		if (!ret)
			ret = i2c_write_reg_delay(fd, 0x51U, 0x94U, 0x45U, 3000U);
		if (!ret) {
			uint8_t cur6e = 0;

			(void)i2c_reg_read(fd, 0x51U, 0x6eU, &cur6e, 1U);
			ret = i2c_write_reg_delay(fd, 0x51U, 0x6eU,
						  (uint8_t)(cur6e | 0x40U), 3000U);
			if (!ret) {
				usleep(200000U);
				ret = i2c_write_reg_delay(fd, 0x51U, 0x6eU,
							  (uint8_t)(cur6e & ~0x40U),
							  3000U);
			}
		}
		if (!ret)
			ret = gn28l96_select_page(fd, 0x02U, 5000U);
		if (!ret)
			ret = i2c_write_reg_delay(fd, 0x51U, 0x88U, 0x6aU, 50000U);
		if (!ret)
			(void)i2c_reg_read(fd, 0x51U, 0x60U, a2_60, sizeof(a2_60));

		close(fd);
		if (ret) {
			fprintf(stderr, "zte-ponctl: GN28L95 binary I2C write failed: %s\n",
				strerror(-ret));
			return 1;
		}

		fill_bin_calib_res(res_out, "GN28L95", false, wrote,
				   apd_head, a2_60);
		printf("calib_status=applied\ncalib_bus=%d\ncalib_chip=GN28L95\n"
		       "calib_a0_eeprom=%u\ncalib_crc32=0x%08x\ncalib_bytes=%u\n"
		       "apd_lut_head=0x%02x 0x%02x 0x%02x 0x%02x\n"
		       "calib_a2_60=0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x\n",
		       bus, a0_present ? 1U : 0U, actual_crc, wrote,
		       apd_head[0], apd_head[1], apd_head[2], apd_head[3],
		       a2_60[0], a2_60[1], a2_60[2], a2_60[3], a2_60[4],
		       a2_60[5], a2_60[6], a2_60[7], a2_60[8], a2_60[9]);
		return 0;
#else
		(void)force;
		fill_bin_calib_res(res_out, "GN28L95", false,
				   gn28l95_count_a2_writes(),
				   &blob[0x3c0], NULL);
		printf("calib_status=verified-host\ncalib_bus=%d\ncalib_chip=GN28L95\n"
		       "calib_crc32=0x%08x\ncalib_bytes=%u\n"
		       "apd_lut_head=0x%02x 0x%02x 0x%02x 0x%02x\n",
		       bus, actual_crc, gn28l95_count_a2_writes(),
		       blob[0x3c0], blob[0x3c1], blob[0x3c2], blob[0x3c3]);
		return 0;
#endif
	}

#ifdef __linux__
	{
		static const uint8_t unlock_seq[5] = {
			0x5dU, 0x2cU, 0x6aU, 0xc9U, 0x8bU,
		};
		char i2c_dev[32], chip_name[16];
		int fd, ret = 0, r;
		unsigned int wrote = 0;
		bool a0_present = false;
		uint8_t marker = 0, probe_a0 = 0;
		uint8_t a2_60[10] = { 0 };
		uint8_t apd_head[4] = { 0 };

		snprintf(i2c_dev, sizeof(i2c_dev), "/dev/i2c-%d", bus);
		fd = open(i2c_dev, O_RDWR | O_CLOEXEC);
		if (fd < 0) {
			fprintf(stderr, "zte-ponctl: open %s failed: %s\n",
				i2c_dev, strerror(errno));
			return 1;
		}

		gn28l96_detect_chip_name(fd, chip_name, sizeof(chip_name));

		/* Idempotency guard (GN28L96.ko Page 0x81 reg 0x88 == 0x6a) */
		if (!force &&
		    gn28l96_select_page(fd, 0x81U, 5000U) == 0 &&
		    i2c_reg_read(fd, 0x51U, 0x88U, &marker, 1U) == 0 &&
		    marker == 0x6aU) {
			(void)i2c_write_reg_delay(fd, 0x51U, 0x8dU, 0x01U, 10000U);
			if (gn28l96_select_page(fd, 0x83U, 5000U) == 0)
				(void)i2c_reg_read(fd, 0x51U, 0xc0U,
						   apd_head, sizeof(apd_head));
			(void)gn28l96_select_page(fd, 0x00U, 5000U);
			(void)i2c_reg_read(fd, 0x51U, 0x60U, a2_60, sizeof(a2_60));
			close(fd);
			fill_bin_calib_res(res_out, chip_name, true,
					   gn28l96_count_a2_writes(),
					   apd_head, a2_60);
			printf("calib_status=already_calibrated\ncalib_bus=%d\n"
			       "calib_chip=%s\ncalib_crc32=0x%08x\ncalib_bytes=%u\n"
			       "apd_lut_head=0x%02x 0x%02x 0x%02x 0x%02x\n"
			       "calib_a2_60=0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x\n",
			       bus, chip_name, actual_crc,
			       gn28l96_count_a2_writes(),
			       apd_head[0], apd_head[1], apd_head[2], apd_head[3],
			       a2_60[0], a2_60[1], a2_60[2], a2_60[3], a2_60[4],
			       a2_60[5], a2_60[6], a2_60[7], a2_60[8], a2_60[9]);
			return 0;
		}

		/* 1. OEM unlock sequence on 0x51:0x7b..0x7f + 200 ms settle */
		for (r = 0; r < 5 && !ret; r++)
			ret = i2c_write_reg_delay(fd, 0x51U,
						  (uint8_t)(0x7bU + r),
						  unlock_seq[r], 3000U);
		if (!ret)
			usleep(200000U);

		/* 2. A0h (0x50:0x00..0xff): probe first; skip NACK on EEPROM-less BOSA */
		if (!ret && i2c_reg_read(fd, 0x50U, 0x00U, &probe_a0, 1U) == 0) {
			a0_present = true;
			for (r = 0; r < 256 && !ret; r++) {
				ret = i2c_write_reg_delay(fd, 0x50U, (uint8_t)r,
							  blob[r], 10000U);
				if (!ret)
					wrote++;
			}
		}

		/* 3. Page 0x82: Bias + Modulation LUTs (128 B <- blob[0x300..0x37f]) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x82U, 5000U);
		for (r = 0x80; r <= 0xff && !ret; r++) {
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)r,
						  blob[0x300 + (r - 0x80)], 3000U);
			if (!ret)
				wrote++;
		}

		/* 4. Page 0x83: odd 0x81..0xbf + all 0xc0..0xff (96 B <- blob[0x380..0x3ff]) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x83U, 5000U);
		for (r = 0x80; r <= 0xff && !ret; r++) {
			if (r < 0xc0 && ((r & 1) == 0))
				continue;
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)r,
						  blob[0x380 + (r - 0x80)], 3000U);
			if (!ret)
				wrote++;
		}
		if (!ret)
			(void)i2c_reg_read(fd, 0x51U, 0xc0U,
					   apd_head, sizeof(apd_head));

		/* 5. Page 0x84: even 0x80..0xfe (64 B <- blob[0x300 + off] >> 2) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x84U, 5000U);
		for (r = 0x80; r <= 0xfe && !ret; r += 2) {
			uint8_t v = (uint8_t)(blob[0x300 + (r - 0x80)] >> 2);

			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)r, v, 3000U);
			if (!ret)
				wrote++;
		}

		/* 6. Page 0x85: even 0x80..0xbe + even 0xc0..0xfe >> 1 (64 B) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x85U, 5000U);
		for (r = 0x80; r <= 0xfe && !ret; r += 2) {
			uint8_t v = blob[0x380 + (r - 0x80)];

			if (r >= 0xc0)
				v >>= 1;
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)r, v, 3000U);
			if (!ret)
				wrote++;
		}

		/* 7. Page 0x86: even 0x80..0xbe (32 B <- blob[0x380 + off] >> 5) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x86U, 5000U);
		for (r = 0x80; r <= 0xbe && !ret; r += 2) {
			uint8_t v = (uint8_t)(blob[0x380 + (r - 0x80)] >> 5);

			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)r, v, 3000U);
			if (!ret)
				wrote++;
		}

		/* 8. A2 Lower (Page 0x00, 0x00..0x7f <- blob[0x100..0x17f], 104 B) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x00U, 5000U);
		for (r = 0x00; r <= 0x7f && !ret; r++) {
			uint8_t v = blob[0x100 + r];

			if (!gn28l96_lower_writable((uint8_t)r))
				continue;
			if (r == 0x6e)
				v &= 0x40U;
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)r, v, 3000U);
			if (!ret)
				wrote++;
		}

		/* 9. Page 0x81 (0x80..0xff <- blob[0x280..0x2ff], 113 B) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x81U, 5000U);
		for (r = 0x80; r <= 0xff && !ret; r++) {
			if (!gn28l96_page81_writable((uint8_t)r))
				continue;
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)r,
						  blob[0x280 + (r - 0x80)], 3000U);
			if (!ret)
				wrote++;
		}

		/* 10. Page 0x80 (0x80..0xff <- blob[0x200..0x27f], 128 B) + 0xa1 = 0x00 */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x80U, 5000U);
		for (r = 0x80; r <= 0xff && !ret; r++) {
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)r,
						  blob[0x200 + (r - 0x80)], 3000U);
			if (!ret)
				wrote++;
		}
		if (!ret) {
			ret = i2c_write_reg_delay(fd, 0x51U, 0xa1U, 0x00U, 3000U);
			if (!ret)
				wrote++;
		}

		/* 11. Page 0x00 Upper (0x80..0xff <- blob[0x180..0x1ff], 124 B) */
		if (!ret)
			ret = gn28l96_select_page(fd, 0x00U, 5000U);
		for (r = 0x80; r <= 0xff && !ret; r++) {
			if (!gn28l96_upper_writable((uint8_t)r))
				continue;
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)r,
						  blob[0x180 + (r - 0x80)], 3000U);
			if (!ret)
				wrote++;
		}

		/* 12. 200 ms soft-reset pulse (0x6e BIT(6)) + 0x81:0x88=0x6a + lock + I2c_mod=1 */
		if (!ret) {
			uint8_t cur6e = 0;

			(void)i2c_reg_read(fd, 0x51U, 0x6eU, &cur6e, 1U);
			ret = i2c_write_reg_delay(fd, 0x51U, 0x6eU,
						  (uint8_t)(cur6e | 0x40U), 3000U);
			if (!ret) {
				usleep(200000U);
				ret = i2c_write_reg_delay(fd, 0x51U, 0x6eU,
							  (uint8_t)(cur6e & ~0x40U),
							  3000U);
			}
		}
		if (!ret)
			ret = gn28l96_select_page(fd, 0x81U, 5000U);
		if (!ret)
			ret = i2c_write_reg_delay(fd, 0x51U, 0x88U, 0x6aU, 3000U);
		if (!ret)
			ret = gn28l96_select_page(fd, 0x02U, 5000U);
		if (!ret)
			ret = gn28l96_select_page(fd, 0x00U, 5000U);
		for (r = 0x7b; r <= 0x7e && !ret; r++)
			ret = i2c_write_reg_delay(fd, 0x51U, (uint8_t)r, 0xffU, 3000U);
		if (!ret)
			ret = gn28l96_select_page(fd, 0x81U, 10000U);
		if (!ret)
			ret = i2c_write_reg_delay(fd, 0x51U, 0x8dU, 0x01U, 10000U);
		if (!ret) {
			(void)gn28l96_select_page(fd, 0x00U, 50000U);
			(void)i2c_reg_read(fd, 0x51U, 0x60U, a2_60, sizeof(a2_60));
		}

		close(fd);
		if (ret) {
			fprintf(stderr, "zte-ponctl: BOSA binary I2C write failed: %s\n",
				strerror(-ret));
			return 1;
		}

		fill_bin_calib_res(res_out, chip_name, false, wrote,
				   apd_head, a2_60);
		printf("calib_status=applied\ncalib_bus=%d\ncalib_chip=%s\n"
		       "calib_a0_eeprom=%u\ncalib_crc32=0x%08x\ncalib_bytes=%u\n"
		       "apd_lut_head=0x%02x 0x%02x 0x%02x 0x%02x\n"
		       "calib_a2_60=0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x\n",
		       bus, chip_name, a0_present ? 1U : 0U, actual_crc, wrote,
		       apd_head[0], apd_head[1], apd_head[2], apd_head[3],
		       a2_60[0], a2_60[1], a2_60[2], a2_60[3], a2_60[4],
		       a2_60[5], a2_60[6], a2_60[7], a2_60[8], a2_60[9]);
		return 0;
	}
#else
	(void)force;
	fill_bin_calib_res(res_out, "GN28L96", false,
			   gn28l96_count_a2_writes(),
			   &blob[0x3c0], NULL);
	printf("calib_status=verified-host\ncalib_bus=%d\ncalib_chip=GN28L96\n"
	       "calib_crc32=0x%08x\ncalib_bytes=%u\n"
	       "apd_lut_head=0x%02x 0x%02x 0x%02x 0x%02x\n",
	       bus, actual_crc, gn28l96_count_a2_writes(),
	       blob[0x3c0], blob[0x3c1], blob[0x3c2], blob[0x3c3]);
	return 0;
#endif
}

static int cmd_calibrate_bin(const char *blob_path, int bus, bool force)
{
	return cmd_calibrate_bin_ex(blob_path, bus, force, NULL);
}

int zte_ponctl_calibrate_bin_run(const char *blob_path, int bus, bool force,
				 struct zte_pon_bin_calib_res *res_out)
{
	return cmd_calibrate_bin_ex(blob_path, bus, force, res_out);
}

static int run_calib_script(bool force)
{
#ifdef ZTE_CORE_MULTICALL
	char *argv_force[] = { "zte-pon-calibrate", "--force", NULL };
	char *argv_norm[] = { "zte-pon-calibrate", NULL };

	return force ? zte_pon_calibrate_main(2, argv_force) :
		       zte_pon_calibrate_main(1, argv_norm);
#else
	pid_t pid = fork();
	int st = 0;

	if (pid < 0)
		return 1;
	if (pid == 0) {
		if (force)
			execl("/usr/sbin/zte-pon-calibrate",
			      "zte-pon-calibrate", "--force", (char *)NULL);
		else
			execl("/usr/sbin/zte-pon-calibrate",
			      "zte-pon-calibrate", (char *)NULL);
		_exit(127);
	}
	if (waitpid(pid, &st, 0) < 0)
		return 1;
	return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
#endif
}

static int cmd_fttr_status(void)
{
	struct zte_fttr_status st;
	char json[2048];
	int n;

	zte_fttr_collect_status(-1, NULL, &st);
	n = zte_fttr_format_json(&st, json, sizeof(json));
	if (n <= 0 || (size_t)n >= sizeof(json)) {
		puts("{\"present\":false}");
		return 1;
	}
	printf("%s\n", json);
	return 0;
}

static int cmd_fttr_calibrate(const char *blob_path, int bus, bool force,
			      bool auto_mtd3)
{
	struct zte_fttr_calib_result res;
	int rc;

	memset(&res, 0, sizeof(res));
	if (auto_mtd3 || (blob_path && !strcmp(blob_path, "auto"))) {
		rc = zte_fttr_calibrate_auto_mtd3(bus, force, true, &res);
	} else {
		if (!blob_path || !*blob_path) {
			fprintf(stderr, "zte-ponctl: fttr-calibrate requires --auto-mtd3 or <bob_ux3326s.bin> [bus]\n");
			return 1;
		}
		rc = zte_fttr_calibrate_from_file(blob_path, bus, force, true, &res);
	}
	if (rc < 0) {
		fprintf(stderr, "zte-ponctl: fttr-calibrate failed (%d: %s)\n",
			rc, strerror(-rc));
		return 1;
	}
	printf("fttr_calib_status=%s\nfttr_chip=%s\nfttr_crc32=0x%08x\n"
	       "fttr_bytes_written=%u\nfttr_pages_verified=%u\n",
	       res.already_calibrated ? "already-calibrated" : "calibrated",
	       res.chip_id[0] ? res.chip_id : "UX3326S",
	       res.crc_computed,
	       (unsigned int)res.bytes_written,
	       (unsigned int)res.pages_verified);
	return 0;
}

static void print_usage(void)
{
	fprintf(stderr,
		"Usage: zte-ponctl <command> [options]\n"
		"Commands:\n"
		"  status [--json|-j]       Show full PON status (human or JSON)\n"
		"  status-json              Emit <2ms structured telemetry JSON\n"
		"  fttr-status              Emit FTTR downstream Mini-OLT / UX3326S JSON\n"
		"  fttr-calibrate [--force] [--auto-mtd3 | <blob>] [bus]  Load 5744B UX3326S calib (laser stays OFF)\n"
		"  apply [--reinit]         Apply UCI / factory PON config to kernel & daemon\n"
		"  reregister               Trigger PLOAM / LOID re-registration\n"
		"  init | reinit [mode]     Initialize or force-reinit PON MAC/SerDes\n"
		"  laser <on|off> | stop    Enable or shut down BOSA TX laser\n"
		"  omci-dump [--json|-j]    Dump last 32 OMCI / EPON 0x8809 OAM PDUs from /dev/zte-pon\n"
		"  diag-snap [out.bin]      Dump opaque binary hardware diagnostic snapshot\n"
		"  ddm | i2c                Read Semtech GN28L96/GN28L97 optical DDM telemetry\n"
		"  factory [--refresh]      Read parameter tags TAGH0201 factory identity\n"
		"  apply-mac [--refresh]    Apply PON MAC (+0), lan1..lanN (+1..+N), extra GE (+N+1), br-lan LA\n"
		"  calibrate | recalibrate  Program GN28L96/GN28L97 BOSA LUTs\n"
		"  calibrate-bin [--force] <blob> [bus]  Program 1028B/1024B binary BOSA image\n"
		"  datapath | gemport       Show active OMCI T-CONT/GEM/VLAN flows\n"
		"  l2br [--json|-j]         Show D-13 v2 pure-L2 optical bridge offload status\n"
		"  sn|mac|loid|loid-password|regid [val]  Get or set credential\n"
		"  watch [secs]             Monitor live PON counters (default 15s)\n");
}

#ifdef ZTE_CORE_MULTICALL
int zte_ponctl_main(int argc, char **argv)
#else
int main(int argc, char **argv)
#endif
{
	const char *dev_path = ZTE_PON_DEV_PATH;
	const char *pon_cfg_path = "/etc/config/pon";
	const char *sock_path = ZTE_PON_SOCK_PATH;
	const char *sub = "status";
	const char *arg1 = NULL;
	const char *arg2 = NULL;
	bool json_flag = false;
	bool reinit_flag = false;
	bool refresh_flag = false;
	bool auto_mtd3_flag = false;
	int i, pos = 0;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-j") || !strcmp(argv[i], "--json")) {
			json_flag = true;
		} else if (!strcmp(argv[i], "--reinit") || !strcmp(argv[i], "--force")) {
			reinit_flag = true;
		} else if (!strcmp(argv[i], "--refresh")) {
			refresh_flag = true;
		} else if (!strcmp(argv[i], "--auto-mtd3")) {
			auto_mtd3_flag = true;
		} else if (!strcmp(argv[i], "--raw")) {
			/* Binary raw output is default for diag-snap */
		} else if ((!strcmp(argv[i], "-d") || !strcmp(argv[i], "--dev")) && i + 1 < argc) {
			dev_path = argv[++i];
		} else if ((!strcmp(argv[i], "-c") || !strcmp(argv[i], "--config")) && i + 1 < argc) {
			pon_cfg_path = argv[++i];
		} else if ((!strcmp(argv[i], "-s") || !strcmp(argv[i], "--sock")) && i + 1 < argc) {
			sock_path = argv[++i];
		} else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
			print_usage();
			return 0;
		} else if (pos == 0) {
			sub = argv[i];
			pos++;
		} else if (pos == 1) {
			arg1 = argv[i];
			pos++;
		} else if (pos == 2) {
			arg2 = argv[i];
			pos++;
		}
	}

	if (!strcmp(sub, "status-json"))
		return cmd_status_json(dev_path, pon_cfg_path, sock_path);
	if (!strcmp(sub, "fttr-status") || !strcmp(sub, "fttr-status-json"))
		return cmd_fttr_status();
	if (!strcmp(sub, "fttr-calibrate"))
		return cmd_fttr_calibrate(arg1, arg2 ? atoi(arg2) : -1,
					  reinit_flag, auto_mtd3_flag);
	if (!strcmp(sub, "l2br-json"))
		return cmd_l2br(dev_path, true);
	if (!strcmp(sub, "l2br"))
		return cmd_l2br(dev_path, json_flag);
	if (!strcmp(sub, "status"))
		return json_flag ?
		       cmd_status_json(dev_path, pon_cfg_path, sock_path) :
		       cmd_status_human(dev_path, pon_cfg_path, sock_path);
	if (!strcmp(sub, "apply") || !strcmp(sub, "configure"))
		return cmd_apply(dev_path, pon_cfg_path, sock_path, reinit_flag, NULL);
	if (!strcmp(sub, "init"))
		return cmd_apply(dev_path, pon_cfg_path, sock_path, false, arg1);
	if (!strcmp(sub, "reinit"))
		return cmd_apply(dev_path, pon_cfg_path, sock_path, true, arg1);
	if (!strcmp(sub, "reregister") || !strcmp(sub, "register")) {
		struct zte_pon_config kcfg = { .flags = ZTE_PON_CFG_F_REREGISTER };

		return send_kernel_cfg(dev_path, &kcfg);
	}
	if (!strcmp(sub, "stop")) {
		struct zte_pon_config kcfg = { .flags = ZTE_PON_CFG_F_STOP_LASER };

		return send_kernel_cfg(dev_path, &kcfg);
	}
	if (!strcmp(sub, "laser")) {
		if (arg1 && (!strcasecmp(arg1, "off") || !strcmp(arg1, "0"))) {
			struct zte_pon_config kcfg = { .flags = ZTE_PON_CFG_F_STOP_LASER };

			return send_kernel_cfg(dev_path, &kcfg);
		}
		return cmd_apply(dev_path, pon_cfg_path, sock_path, false, NULL);
	}
	if (!strcmp(sub, "omci-dump"))
		return cmd_omci_dump(dev_path, json_flag);
	if (!strcmp(sub, "diag-snap"))
		return cmd_diag_snap(dev_path, arg1);
	if (!strcmp(sub, "ddm") || !strcmp(sub, "i2c") || !strcmp(sub, "optical") ||
	    !strcmp(sub, "unlock"))
		return cmd_ddm(pon_cfg_path);
	if (!strcmp(sub, "factory"))
		return cmd_factory(refresh_flag);
	if (!strcmp(sub, "apply-mac") || !strcmp(sub, "apply_mac"))
		return cmd_apply_mac(pon_cfg_path, refresh_flag);
	if (!strcmp(sub, "calibrate"))
		return run_calib_script(reinit_flag);
	if (!strcmp(sub, "recalibrate"))
		return run_calib_script(true);
	if (!strcmp(sub, "calibrate-bin"))
		return cmd_calibrate_bin(arg1, arg2 ? atoi(arg2) : -1, reinit_flag);
	if (!strcmp(sub, "datapath") || !strcmp(sub, "gemport")) {
		struct zte_strbuf dp;

		sb_init(&dp, 512);
		if (query_pond_ipc(sock_path, "DATAPATH\n", &dp) ||
		    query_kernel_datapath_json(dev_path, &dp))
			printf("%s\n", dp.buf);
		else
			printf("{\"service_ready\":false,\"count\":0,\"candidates\":[]}\n");
		sb_free(&dp);
		return 0;
	}
	if (!strcmp(sub, "dump")) {
		(void)cmd_status_human(dev_path, pon_cfg_path, sock_path);
		return cmd_omci_dump(dev_path, false);
	}
	if (!strcmp(sub, "sn") || !strcmp(sub, "mac") ||
	    !strcmp(sub, "pon-mac") || !strcmp(sub, "macaddr") ||
	    !strcmp(sub, "loid") || !strcmp(sub, "loid-password") ||
	    !strcmp(sub, "regid"))
		return cmd_cred_update(dev_path, pon_cfg_path, sock_path, sub, arg1);
	if (!strcmp(sub, "watch"))
		return cmd_watch(dev_path, arg1 ? atoi(arg1) : 15);

	print_usage();
	return 1;
}
