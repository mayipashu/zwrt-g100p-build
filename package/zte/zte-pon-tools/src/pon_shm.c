/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * zte-pond in-process zero-fork telemetry aggregator & SeqLock mmap producer.
 * Replaces 3 concurrent LuCI shell/process polls (zte-pon-mgr + zte-npu-status
 * + calib.state) with an adaptive event-driven shared memory page:
 *   - Active LuCI viewer (<= 15s since last ubus tick): 2,000 ms fast cadence
 *   - Background idle (> 15s without viewer): 30,000 ms deep-sleep cadence
 *   - Physical link/carrier changes: 0 ms instant wakeup via NETLINK_ROUTE
 */
#include "zte_pond.h"
#include "zte_epon_fec.h"
#include "ux3326s_fttr.h"
#include "zte_pon_shm.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#endif

#define ETH_SYS_DIR		"/sys/devices/platform/soc/19000000.ethernet"
#define L2BR_DBG_PATH		"/sys/kernel/debug/zx279133-l2br"
#define CPU_POL_DIR		"/sys/devices/system/cpu/cpufreq/policy0"

#define SHM_FAST_INTERVAL_MS	2000ULL
#define SHM_IDLE_INTERVAL_MS	30000ULL
#define SHM_VIEWER_LEASE_MS	15000ULL
#define SHM_SLOW_SUB_INTERVAL	6000ULL

struct shm_port_prev {
	uint64_t rx_bytes;
	uint64_t tx_bytes;
	uint64_t sample_ms;
	bool     valid;
};

struct zte_pond_shm_engine {
	int      shm_fd;
	int      nl_fd;
	volatile struct zte_pon_shm *map;
	struct zte_pon_shm stage;

	uint64_t next_sample_ms;
	uint64_t last_slow_ms;
	uint32_t last_static_hash;
	struct shm_port_prev port_prev[ZTE_PON_SHM_MAX_PORTS];

	/* Cached /etc/config/firewall mtime so we never re-parse unchanged UCI */
	time_t   fw_mtime;
	ino_t    fw_ino;
	uint8_t  fw_flow_sw;
	uint8_t  fw_flow_hw;
	uint8_t  fw_fullcone;

	/* Cached hwmon sysfs paths discovered once */
	bool     hwmon_scanned;
	char     hwmon_cpu[96];
	char     hwmon_w24[96];
	char     hwmon_w5[96];
};

static struct zte_pond_shm_engine g_shm_eng = {
	.shm_fd = -1,
	.nl_fd = -1,
	.map = NULL,
};

static bool shm_read_line(const char *path, char *out, size_t out_sz)
{
	int fd;
	ssize_t n;
	size_t len;

	if (!out || out_sz == 0U)
		return false;
	out[0] = '\0';
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	n = read(fd, out, out_sz - 1U);
	close(fd);
	if (n <= 0)
		return false;
	out[n] = '\0';
	len = (size_t)n;
	for (size_t k = 0; k < len; k++) {
		if (out[k] == '\n' || out[k] == '\r') {
			out[k] = '\0';
			len = k;
			break;
		}
	}
	while (len > 0U && (out[len - 1U] == ' ' || out[len - 1U] == '\t'))
		out[--len] = '\0';
	return true;
}

static uint64_t shm_read_u64(const char *path, uint64_t defval)
{
	char buf[48];

	if (!shm_read_line(path, buf, sizeof(buf)) || !buf[0])
		return defval;
	return (uint64_t)strtoull(buf, NULL, 10);
}

static int32_t shm_read_i32(const char *path, int32_t defval)
{
	char buf[48];

	if (!shm_read_line(path, buf, sizeof(buf)) || !buf[0])
		return defval;
	return (int32_t)strtol(buf, NULL, 10);
}

static bool shm_extract_kv_token(const char *text, const char *key,
				 char *out, size_t out_sz)
{
	size_t klen;
	const char *p;

	if (!out || out_sz == 0U)
		return false;
	out[0] = '\0';
	if (!text || !key || !*key)
		return false;
	klen = strlen(key);
	p = text;
	while (*p) {
		while (*p && isspace((unsigned char)*p))
			p++;
		if (!*p)
			break;
		if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
			const char *v = p + klen + 1U;
			size_t w = 0;

			while (v[w] && !isspace((unsigned char)v[w]) && w + 1U < out_sz) {
				out[w] = v[w];
				w++;
			}
			out[w] = '\0';
			return true;
		}
		while (*p && !isspace((unsigned char)*p))
			p++;
	}
	return false;
}

static void shm_discover_hwmon_paths(struct zte_pond_shm_engine *eng)
{
	DIR *dir;
	struct dirent *de;

	if (eng->hwmon_scanned)
		return;
	eng->hwmon_scanned = true;

	dir = opendir("/sys/class/hwmon");
	if (!dir)
		return;
	while ((de = readdir(dir)) != NULL) {
		char npath[128], tpath[128], hname[48];
		struct stat sb;

		if (strncmp(de->d_name, "hwmon", 5) != 0)
			continue;
		snprintf(npath, sizeof(npath), "/sys/class/hwmon/%s/name", de->d_name);
		snprintf(tpath, sizeof(tpath), "/sys/class/hwmon/%s/temp1_input", de->d_name);
		if (!shm_read_line(npath, hname, sizeof(hname)) || stat(tpath, &sb) != 0)
			continue;
		if (strcmp(hname, "zx279133_pvt") == 0)
			snprintf(eng->hwmon_cpu, sizeof(eng->hwmon_cpu), "%s", tpath);
		else if (strcmp(hname, "mt7996_phy0.0") == 0)
			snprintf(eng->hwmon_w24, sizeof(eng->hwmon_w24), "%s", tpath);
		else if (strcmp(hname, "mt7996_phy0.1") == 0)
			snprintf(eng->hwmon_w5, sizeof(eng->hwmon_w5), "%s", tpath);
	}
	closedir(dir);
}

static int32_t shm_read_temp_x10(const char *path)
{
	int32_t raw;

	if (!path || !path[0])
		return -1000;
	raw = shm_read_i32(path, -1000000);
	if (raw <= -999999)
		return -1000;
	return (raw >= 0) ? ((raw + 50) / 100) : ((raw - 50) / 100);
}

static void shm_refresh_firewall_uci(struct zte_pond_shm_engine *eng)
{
	struct stat sb;
	FILE *fp;
	char line[256];
	bool in_defaults = false;

	if (stat("/etc/config/firewall", &sb) != 0)
		return;
	if (sb.st_mtime == eng->fw_mtime && sb.st_ino == eng->fw_ino)
		return;

	fp = fopen("/etc/config/firewall", "r");
	if (!fp)
		return;

	eng->fw_mtime = sb.st_mtime;
	eng->fw_ino = sb.st_ino;
	eng->fw_flow_sw = 0;
	eng->fw_flow_hw = 0;
	eng->fw_fullcone = 0;

	while (fgets(line, sizeof(line), fp)) {
		char *p = line;

		while (*p && isspace((unsigned char)*p))
			p++;
		if (!*p || *p == '#')
			continue;
		if (strncmp(p, "config", 6) == 0 && isspace((unsigned char)p[6])) {
			p += 6;
			while (*p && isspace((unsigned char)*p))
				p++;
			in_defaults = (strncmp(p, "defaults", 8) == 0 &&
				       (!p[8] || isspace((unsigned char)p[8])));
			continue;
		}
		if (!in_defaults || strncmp(p, "option", 6) != 0 ||
		    !isspace((unsigned char)p[6]))
			continue;
		p += 6;
		while (*p && isspace((unsigned char)*p))
			p++;
		if (strncmp(p, "flow_offloading_hw", 18) == 0 &&
		    isspace((unsigned char)p[18])) {
			eng->fw_flow_hw = (strstr(p + 18, "1") != NULL) ? 1U : 0U;
		} else if (strncmp(p, "flow_offloading", 15) == 0 &&
			   isspace((unsigned char)p[15])) {
			eng->fw_flow_sw = (strstr(p + 15, "1") != NULL) ? 1U : 0U;
		} else if (strncmp(p, "fullcone", 8) == 0 &&
			   isspace((unsigned char)p[8])) {
			if (strstr(p + 8, "2") != NULL)
				eng->fw_fullcone = 2U;
			else if (strstr(p + 8, "1") != NULL)
				eng->fw_fullcone = 1U;
		}
	}
	fclose(fp);
}

static void shm_sample_npu_and_system(struct zte_pond_shm_engine *eng,
				      struct zte_pon_shm *st, bool do_slow)
{
	char buf[384], tok[48];

	shm_refresh_firewall_uci(eng);
	st->npu_flow_offload = eng->fw_flow_sw;
	st->npu_flow_offload_hw = eng->fw_flow_hw;
	st->npu_fullcone = eng->fw_fullcone;
	/* Reserved for ABI compatibility. Only an nft ruleset read can confirm it. */
	st->npu_fullcone_active = 0U;

	st->npu_ready = 0U;
	if (shm_read_line(ETH_SYS_DIR "/offload_info", buf, sizeof(buf))) {
		if (shm_extract_kv_token(buf, "ready", tok, sizeof(tok)))
			st->npu_ready = (uint8_t)(atoi(tok) != 0);
		if (shm_extract_kv_token(buf, "api", tok, sizeof(tok)))
			st->npu_api = (uint16_t)strtoul(tok, NULL, 10);
		if (shm_extract_kv_token(buf, "ddr_bytes", tok, sizeof(tok)))
			st->npu_ddr_mb = (uint32_t)(strtoull(tok, NULL, 10) >> 20);
	}
	if (shm_read_line(ETH_SYS_DIR "/npu_qos", buf, sizeof(buf))) {
		if (shm_extract_kv_token(buf, "enabled", tok, sizeof(tok)))
			st->npu_qos_enabled = (uint8_t)(atoi(tok) != 0);
		if (shm_extract_kv_token(buf, "seddr_mb", tok, sizeof(tok)))
			st->npu_seddr_mb = (uint32_t)strtoul(tok, NULL, 10);
	}
	(void)shm_read_line(ETH_SYS_DIR "/wan_ports", st->npu_wan_ports,
			    sizeof(st->npu_wan_ports));

	st->npu_zcam_used = UINT32_MAX;
	if (shm_read_line(ETH_SYS_DIR "/offload_summary", buf, sizeof(buf)) &&
	    shm_extract_kv_token(buf, "version", tok, sizeof(tok)) && !strcmp(tok, "1") &&
	    shm_extract_kv_token(buf, "ready", tok, sizeof(tok)) && !strcmp(tok, "1") &&
	    shm_extract_kv_token(buf, "generation", tok, sizeof(tok)) &&
	    shm_extract_kv_token(buf, "zcam_capacity", tok, sizeof(tok))) {
		char *end;
		unsigned long cap = strtoul(tok, &end, 10);

		if (cap && cap < UINT32_MAX && !*end &&
		    shm_extract_kv_token(buf, "zcam_used", tok, sizeof(tok))) {
			unsigned long used = strtoul(tok, &end, 10);

			if (end != tok && !*end && used <= cap)
				st->npu_zcam_used = (uint32_t)used;
		}
	}
	if (shm_read_line(L2BR_DBG_PATH, buf, sizeof(buf))) {
		if (shm_extract_kv_token(buf, "ppu_armed", tok, sizeof(tok)))
			st->npu_l2br_armed = (uint8_t)(atoi(tok) != 0);
	}

	st->npu_conntrack_total = UINT32_MAX;
	st->npu_conntrack_offload = UINT32_MAX;

	if (!shm_read_line("/proc/sys/net/ipv4/tcp_congestion_control",
			   st->npu_tcp_cc, sizeof(st->npu_tcp_cc)))
		st->npu_tcp_cc[0] = '\0';

	st->sys_cpu_cur_khz = (uint32_t)shm_read_u64(CPU_POL_DIR "/scaling_cur_freq", 0ULL);
	st->sys_cpu_max_khz = (uint32_t)shm_read_u64(CPU_POL_DIR "/scaling_max_freq", 0ULL);
	if (!shm_read_line(CPU_POL_DIR "/scaling_governor",
			   st->sys_cpu_gov, sizeof(st->sys_cpu_gov)))
		st->sys_cpu_gov[0] = '\0';

	shm_discover_hwmon_paths(eng);
	st->sys_temp_cpu_x10 = shm_read_temp_x10(eng->hwmon_cpu);
	if (st->sys_temp_cpu_x10 <= -1000)
		st->sys_temp_cpu_x10 = shm_read_temp_x10("/sys/class/thermal/thermal_zone0/temp");
	st->sys_temp_wifi24_x10 = shm_read_temp_x10(eng->hwmon_w24);
	st->sys_temp_wifi5_x10 = shm_read_temp_x10(eng->hwmon_w5);

	{
		FILE *mfp = fopen("/proc/meminfo", "r");
		if (mfp) {
			char mline[128];
			uint32_t mtot = 0U, mavail = 0U;
			int got = 0;

			while (got < 2 && fgets(mline, sizeof(mline), mfp)) {
				if (strncmp(mline, "MemTotal:", 9) == 0) {
					mtot = (uint32_t)strtoul(mline + 9, NULL, 10);
					got++;
				} else if (strncmp(mline, "MemAvailable:", 13) == 0) {
					mavail = (uint32_t)strtoul(mline + 13, NULL, 10);
					got++;
				}
			}
			fclose(mfp);
			st->sys_mem_total_kb = mtot;
			st->sys_mem_avail_kb = mavail;
			st->sys_mem_used_kb = (mtot > mavail) ? (mtot - mavail) : 0U;
		}
	}

	if (do_slow) {
		FILE *sfp = fopen("/proc/swaps", "r");
		if (sfp) {
			char sline[160];
			uint32_t ztot = 0U, zused = 0U;

			while (fgets(sline, sizeof(sline), sfp)) {
				char sdev[48], stype[24];
				unsigned int sz = 0U, su = 0U;

				if (strstr(sline, "zram") != NULL &&
				    sscanf(sline, "%47s %23s %u %u", sdev, stype, &sz, &su) == 4) {
					ztot += sz;
					zused += su;
				}
			}
			fclose(sfp);
			st->sys_zram_total_kb = ztot;
			st->sys_zram_used_kb = zused;
		}
	}

	if (shm_read_line("/proc/loadavg", buf, sizeof(buf))) {
		char *sp = strchr(buf, ' ');
		if (sp)
			*sp = '\0';
		snprintf(st->sys_load1, sizeof(st->sys_load1), "%s", buf);
	}
	if (shm_read_line("/proc/uptime", buf, sizeof(buf)))
		st->sys_uptime_sec = (uint32_t)strtoul(buf, NULL, 10);
}

static void shm_sample_ports(struct zte_pond_shm_engine *eng,
			     const char *pon_dev, uint64_t now_ms,
			     struct zte_pon_shm *st)
{
	static const char * const lan_devs[5] = { "lan1", "lan2", "lan3", "lan4", "lan5" };
	static const char * const lan_caps[5] = { "2.5G", "1G", "1G", "1G", "1G" };
	const char *pnames[ZTE_PON_SHM_MAX_PORTS];
	const char *pcaps[ZTE_PON_SHM_MAX_PORTS];

	pnames[0] = (pon_dev && *pon_dev) ? pon_dev : "pon";
	pcaps[0] = "10G/2.5G";
	for (size_t idx = 0; idx < 5U; idx++) {
		pnames[idx + 1U] = lan_devs[idx];
		pcaps[idx + 1U] = lan_caps[idx];
	}

	st->port_count = ZTE_PON_SHM_MAX_PORTS;
	for (size_t idx = 0; idx < ZTE_PON_SHM_MAX_PORTS; idx++) {
		struct zte_pon_shm_port *pt = &st->ports[idx];
		struct shm_port_prev *pv = &eng->port_prev[idx];
		char pbuf[128];
		struct stat sb;

		memset(pt, 0, sizeof(*pt));
		snprintf(pt->name, sizeof(pt->name), "%s", pnames[idx]);
		snprintf(pt->cap, sizeof(pt->cap), "%s", pcaps[idx]);

		snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%s", pnames[idx]);
		if (stat(pbuf, &sb) != 0) {
			snprintf(pt->operstate, sizeof(pt->operstate), "absent");
			pv->valid = false;
			continue;
		}
		pt->present = 1U;

		snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%s/operstate", pnames[idx]);
		if (!shm_read_line(pbuf, pt->operstate, sizeof(pt->operstate)))
			snprintf(pt->operstate, sizeof(pt->operstate), "down");

		snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%s/carrier", pnames[idx]);
		pt->up = (shm_read_i32(pbuf, 0) == 1) ? 1U : 0U;

		snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%s/speed", pnames[idx]);
		pt->speed_mbps = pt->up ? shm_read_i32(pbuf, -1) : -1;
		if (idx == 0U && pt->up && pt->speed_mbps <= 0)
			pt->speed_mbps = 10000;

		snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%s/duplex", pnames[idx]);
		if (!shm_read_line(pbuf, pt->duplex, sizeof(pt->duplex)))
			snprintf(pt->duplex, sizeof(pt->duplex), "unknown");

		snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%s/statistics/rx_bytes", pnames[idx]);
		pt->rx_bytes = shm_read_u64(pbuf, 0ULL);
		snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%s/statistics/tx_bytes", pnames[idx]);
		pt->tx_bytes = shm_read_u64(pbuf, 0ULL);

		if (pv->valid && now_ms > pv->sample_ms) {
			uint64_t dt_ms = now_ms - pv->sample_ms;
			uint64_t drx = (pt->rx_bytes >= pv->rx_bytes) ?
				       (pt->rx_bytes - pv->rx_bytes) : 0ULL;
			uint64_t dtx = (pt->tx_bytes >= pv->tx_bytes) ?
				       (pt->tx_bytes - pv->tx_bytes) : 0ULL;

			pt->rx_bps = (drx * 8000ULL) / dt_ms;
			pt->tx_bps = (dtx * 8000ULL) / dt_ms;
		}
		pv->rx_bytes = pt->rx_bytes;
		pv->tx_bytes = pt->tx_bytes;
		pv->sample_ms = now_ms;
		pv->valid = true;
	}
}

/* The SPI driver exposes a multi-line snapshot. Its CPU and PHY-side
 * SerDes links are independent of the copper speed and FTTR optics. */
static int zx201_bit(const char *buf, const char *key)
{
	char token[8];

	if (!shm_extract_kv_token(buf, key, token, sizeof(token)) ||
	    (token[0] != '0' && token[0] != '1') || token[1])
		return -1;
	return token[0] - '0';
}

static void shm_sample_zx201(struct zte_pon_shm *st, const char *root, const char *legacy)
{
	char buf[512], token[32];
	struct zte_pon_shm_port *lan = &st->ports[ZTE_ZX201_LAN1_INDEX];
	int ready, cpu, phy;
	uint16_t flags = 0;

	st->npu_zx201_id[0] = 0;
	if (zte_zx201_read_links(root, buf, sizeof(buf))) {
		int pll = zx201_bit(buf, "cpu_10g_pll_locked");
		int cdr = zx201_bit(buf, "cpu_10g_cdr_locked");
		int inner = zx201_bit(buf, "innerport_xmac0_link");
		int mac = zx201_bit(buf, "rj45_xmac3_link");
		int base = zx201_bit(buf, "rj45_2500basex_pll_locked");

		flags = ZTE_ZX201_SPI_LINKS;
		ready = pll >= 0 && cdr >= 0 && inner >= 0 ? 1 : -1;
		cpu = ready == 1 ? (pll && cdr && inner) : -1;
		if (mac >= 0 && base >= 0)
			flags |= ZTE_ZX201_XMAC3_VALID | ((mac && base) ? ZTE_ZX201_XMAC3_UP : 0);
		phy = zx201_bit(buf, "rj45_link");
		lan->up = phy == 1;
		lan->speed_mbps = -1;
		lan->duplex[0] = 0;
		if (phy == 1 && shm_extract_kv_token(buf, "rj45_speed_mbps", token, sizeof(token))) {
			if (!strcmp(token, "10") || !strcmp(token, "100") ||
			    !strcmp(token, "1000") || !strcmp(token, "2500"))
				lan->speed_mbps = atoi(token);
		}
		if (phy == 1 && shm_extract_kv_token(buf, "rj45_duplex", token, sizeof(token)) &&
		    (!strcmp(token, "full") || !strcmp(token, "half")))
			snprintf(lan->duplex, sizeof(lan->duplex), "%.4s", token);
	} else if (shm_read_line(legacy, buf, sizeof(buf))) {
		ready = zx201_bit(buf, "ready");
		cpu = zx201_bit(buf, "xmac2_10g_link");
		phy = zx201_bit(buf, "xmac3_phy_link");
		shm_extract_kv_token(buf, "chip_id", st->npu_zx201_id, sizeof(st->npu_zx201_id));
	} else {
		ready = cpu = phy = -1;
	}

	st->npu_zx201_ready = ready == 1;
	st->npu_zx201_10g_link = cpu == 1;
	st->npu_zx201_phy_link = phy == 1;
	st->npu_zx201_flags = flags | (ready >= 0 ? ZTE_ZX201_READY_VALID : 0) |
		(cpu >= 0 ? ZTE_ZX201_CPU_VALID : 0) | (phy >= 0 ? ZTE_ZX201_PHY_VALID : 0);
}

static void shm_sample_pon_vlans(const char *base_dev, struct zte_pon_shm *st)
{
	DIR *dir;
	struct dirent *de;
	char prefix[24];
	size_t plen;
	uint8_t cnt = 0U;

	st->vlan_count = 0U;
	snprintf(prefix, sizeof(prefix), "%s.", (base_dev && *base_dev) ? base_dev : "pon");
	plen = strlen(prefix);
	dir = opendir("/sys/class/net");
	if (!dir)
		return;

	while ((de = readdir(dir)) != NULL && cnt < ZTE_PON_SHM_MAX_VLANS) {
		struct zte_pon_shm_vlan *v;
		char pbuf[160];
		unsigned long vid_ul;

		if (strncmp(de->d_name, prefix, plen) != 0 ||
		    !isdigit((unsigned char)de->d_name[plen]))
			continue;
		vid_ul = strtoul(de->d_name + plen, NULL, 10);
		if (vid_ul < 1UL || vid_ul > 4094UL)
			continue;

		v = &st->vlans[cnt++];
		memset(v, 0, sizeof(*v));
		v->present = 1U;
		v->vid = (uint16_t)vid_ul;
		snprintf(v->name, sizeof(v->name), "%s", de->d_name);

		snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%s/operstate", de->d_name);
		if (!shm_read_line(pbuf, v->operstate, sizeof(v->operstate)))
			snprintf(v->operstate, sizeof(v->operstate), "down");
		snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%s/carrier", de->d_name);
		v->carrier = (shm_read_i32(pbuf, 0) == 1) ? 1U : 0U;
		snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%s/statistics/rx_packets", de->d_name);
		v->rx_packets = shm_read_u64(pbuf, 0ULL);
		snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%s/statistics/rx_bytes", de->d_name);
		v->rx_bytes = shm_read_u64(pbuf, 0ULL);
		snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%s/statistics/tx_packets", de->d_name);
		v->tx_packets = shm_read_u64(pbuf, 0ULL);
		snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%s/statistics/tx_bytes", de->d_name);
		v->tx_bytes = shm_read_u64(pbuf, 0ULL);
	}
	closedir(dir);
	st->vlan_count = cnt;
}

static void shm_sample_optical(struct zte_pond_ctx *ctx, struct zte_pon_shm *st,
			       bool do_slow)
{
	uint8_t a2[10] = { 0 };
	int bus = -1;

	if (do_slow || !st->opt_calib_part[0]) {
		char mtd_dev[64], mtd_idx[32], line[256];
		FILE *fp;

		snprintf(st->opt_chip, sizeof(st->opt_chip), "GN28L95");
		if (zte_find_mtd_dev("GN25L95_datas", mtd_dev, sizeof(mtd_dev),
				     mtd_idx, sizeof(mtd_idx)) == 0 ||
		    zte_find_mtd_dev("parameter tags", mtd_dev, sizeof(mtd_dev),
				     mtd_idx, sizeof(mtd_idx)) == 0 ||
		    zte_find_mtd_dev("usercfg", mtd_dev, sizeof(mtd_dev),
				     mtd_idx, sizeof(mtd_idx)) == 0) {
			snprintf(st->opt_calib_part, sizeof(st->opt_calib_part), "%.15s", mtd_idx);
			if (!st->opt_calib_status[0])
				snprintf(st->opt_calib_status, sizeof(st->opt_calib_status),
					 "partition_present");
		} else {
			snprintf(st->opt_calib_part, sizeof(st->opt_calib_part), "missing");
			snprintf(st->opt_calib_status, sizeof(st->opt_calib_status), "missing");
		}

		fp = fopen(ZTE_PON_CALIB_STATE, "r");
		if (fp) {
			while (fgets(line, sizeof(line), fp)) {
				char *eq = strchr(line, '=');
				size_t vl;

				if (!eq)
					continue;
				*eq++ = '\0';
				vl = strlen(eq);
				while (vl > 0U && (eq[vl - 1U] == '\n' || eq[vl - 1U] == '\r'))
					eq[--vl] = '\0';
				if (!strcmp(line, "calib_status") && *eq)
					snprintf(st->opt_calib_status, sizeof(st->opt_calib_status),
						 "%s", eq);
				else if (!strcmp(line, "calib_part") && *eq)
					snprintf(st->opt_calib_part, sizeof(st->opt_calib_part),
						 "%.15s", eq);
				else if (!strcmp(line, "calib_bytes") && *eq)
					st->opt_calib_bytes = (uint32_t)strtoul(eq, NULL, 10);
				else if ((!strcmp(line, "calib_chip") || !strcmp(line, "chip")) && *eq)
					snprintf(st->opt_chip, sizeof(st->opt_chip), "%s", eq);
			}
			fclose(fp);
		}
	}

	st->opt_calib_busy = zte_is_calib_lock_active() ? 1U : 0U;
	if (zte_read_bosa_ddm_raw(ctx->cfg.i2c_bus, a2, &bus)) {
		int16_t temp_raw = (int16_t)(((uint16_t)a2[0] << 8) | a2[1]);
		uint16_t vcc_raw = (uint16_t)(((uint16_t)a2[2] << 8) | a2[3]);
		uint16_t bias_raw = (uint16_t)(((uint16_t)a2[4] << 8) | a2[5]);
		uint16_t tx_raw = (uint16_t)(((uint16_t)a2[6] << 8) | a2[7]);
		uint16_t rx_raw = (uint16_t)(((uint16_t)a2[8] << 8) | a2[9]);
		double tx_mw = (double)tx_raw * 0.0001;
		double rx_mw = (double)rx_raw * 0.0001;
		double tx_dbm = (tx_mw > 0.0001) ? (10.0 * log10(tx_mw)) : -40.0;
		double rx_dbm = (rx_mw > 0.0001) ? (10.0 * log10(rx_mw)) : -40.0;
		int32_t rx_x100 = (int32_t)lround(rx_dbm * 100.0);
		int32_t tx_x100 = (int32_t)lround(tx_dbm * 100.0);

		snprintf(st->opt_i2c_bus, sizeof(st->opt_i2c_bus), "%d", bus);
		snprintf(st->opt_a2_status, sizeof(st->opt_a2_status), "raw");
		st->opt_valid_ddm = 1U;
		st->opt_temp_x100 = (int32_t)lround(((double)temp_raw / 256.0) * 100.0);
		st->opt_vcc_mv = (int32_t)((vcc_raw + 5U) / 10U);
		st->opt_bias_ua10 = (int32_t)((uint32_t)bias_raw / 5U);
		st->opt_tx_dbm_x100 = tx_x100;
		st->opt_rx_dbm_x100 = rx_x100;

		if (rx_x100 < -32000)
			rx_x100 = -32000;
		if (rx_x100 > 32000)
			rx_x100 = 32000;
		if (tx_x100 < -32000)
			tx_x100 = -32000;
		if (tx_x100 > 32000)
			tx_x100 = 32000;

		st->rx_dbm_ring[st->opt_ring_head] = st->rx_los ? ZTE_PON_SHM_DBM_INVALID : (int16_t)rx_x100;
		st->tx_dbm_ring[st->opt_ring_head] = (int16_t)tx_x100;
		st->opt_ring_head = (uint16_t)((st->opt_ring_head + 1U) % ZTE_PON_SHM_HIST_LEN);
		if (st->opt_ring_count < ZTE_PON_SHM_HIST_LEN)
			st->opt_ring_count++;
	} else {
		if (bus >= 0)
			snprintf(st->opt_i2c_bus, sizeof(st->opt_i2c_bus), "%d", bus);
		else if (!st->opt_i2c_bus[0])
			snprintf(st->opt_i2c_bus, sizeof(st->opt_i2c_bus), "unavailable");
		st->opt_valid_ddm = 0U;
	}
}

static void shm_store_fttr(struct zte_pon_shm *st, const struct zte_fttr_status *ft)
{
	st->fttr_present = ft->present ? 1U : 0U;
	st->fttr_flags = 0;
	st->fttr_onu_online = 0;
	st->fttr_onu_total = 0;
	if (!ft->present)
		return;

	snprintf(st->fttr_mode, sizeof(st->fttr_mode), "%s", ft->mode);
	snprintf(st->fttr_phase, sizeof(st->fttr_phase), "%s", ft->miniolt_phase);
	st->fttr_flags = ft->zx201.flags;
	if (ft->onu_counts_valid && ft->onu_online <= ft->onu_total) {
		st->fttr_flags |= ZTE_FTTR_COUNTS_VALID;
		st->fttr_onu_online = ft->onu_online;
		st->fttr_onu_total = ft->onu_total;
	}
	st->fttr_zx201_ready = ft->zx201.ready ? 1U : 0U;
	st->fttr_zx201_chip_id = ft->zx201.chip_id;
	st->fttr_pon_abs = ft->zx201.pon_abs ? 1U : 0U;
	st->fttr_bob_rst_n = ft->zx201.bob_reset_n ? 1U : 0U;
	st->fttr_tx_disable = ft->zx201.tx_disable ? 1U : 0U;
	st->fttr_ctrl_en = ft->zx201.fttr_ctrl_en ? 1U : 0U;
	st->fttr_die_temp_raw = ft->zx201.die_temp_raw;

	st->fttr_bosa_present = ft->bosa.present ? 1U : 0U;
	st->fttr_bosa_calibrated = ft->bosa.calibrated ? 1U : 0U;
	st->fttr_bosa_valid_ddm = ft->bosa.valid_ddm ? 1U : 0U;
	st->fttr_bosa_bus = (uint8_t)(ft->bosa.i2c_bus >= 0 ? ft->bosa.i2c_bus : 1);
	st->fttr_bosa_addr = ft->bosa.i2c_addr;
	snprintf(st->fttr_bosa_chip, sizeof(st->fttr_bosa_chip), "%s",
		 ft->bosa.chip[0] ? ft->bosa.chip : "UX3326S");
	snprintf(st->fttr_calib_part, sizeof(st->fttr_calib_part), "%s",
		 ft->bosa.calib_part);
	memcpy(st->fttr_raw_ddm, ft->bosa.raw_ddm, sizeof(st->fttr_raw_ddm));
	if (ft->bosa.valid_ddm) {
		st->fttr_temp_x100 = (int32_t)lround(ft->bosa.temp_c * 100.0);
		st->fttr_vcc_mv = (int32_t)lround(ft->bosa.vcc_v * 1000.0);
		st->fttr_bias_ua10 = (int32_t)lround(ft->bosa.tx_bias_ma * 100.0);
		st->fttr_tx_dbm_x100 = (int32_t)lround(ft->bosa.tx_power_dbm * 100.0);
		st->fttr_rx_dbm_x100 = (int32_t)lround(ft->bosa.rx_power_dbm * 100.0);
	}
}

static void shm_sample_fttr(struct zte_pon_shm *st)
{
	struct zte_fttr_status ft;

	zte_fttr_collect_status(-1, NULL, &ft);
	shm_store_fttr(st, &ft);
}

static uint32_t fnv1a_step(uint32_t h, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;

	for (size_t k = 0; k < len; k++) {
		h ^= (uint32_t)p[k];
		h *= 16777619U;
	}
	return h;
}

static uint32_t shm_compute_static_hash(const struct zte_pon_shm *st)
{
	uint32_t h = 2166136261U;

	h = fnv1a_step(h, st->fac_model, sizeof(st->fac_model));
	h = fnv1a_step(h, st->fac_sn, sizeof(st->fac_sn));
	h = fnv1a_step(h, st->fac_mac, sizeof(st->fac_mac));
	h = fnv1a_step(h, st->mode_str, sizeof(st->mode_str));
	h = fnv1a_step(h, st->active_sn, sizeof(st->active_sn));
	h = fnv1a_step(h, st->active_loid, sizeof(st->active_loid));
	h = fnv1a_step(h, st->olt_vendor_id, sizeof(st->olt_vendor_id));
	h = fnv1a_step(h, &st->flow_count, sizeof(st->flow_count));
	h = fnv1a_step(h, st->flows, (size_t)st->flow_count * sizeof(st->flows[0]));
	h = fnv1a_step(h, &st->vlan_count, sizeof(st->vlan_count));
	for (uint8_t k = 0; k < st->vlan_count; k++)
		h = fnv1a_step(h, st->vlans[k].name, sizeof(st->vlans[k].name));
	h = fnv1a_step(h, &st->l2br_slot_count, sizeof(st->l2br_slot_count));
	h = fnv1a_step(h, st->l2br_slots,
		       (size_t)st->l2br_slot_count * sizeof(st->l2br_slots[0]));
	return h;
}

int zte_pond_shm_init(struct zte_pond_ctx *ctx)
{
	void *m;
	size_t idx;

	(void)ctx;
	if (g_shm_eng.map)
		return 0;

	g_shm_eng.shm_fd = open(ZTE_PON_SHM_PATH, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
	if (g_shm_eng.shm_fd < 0)
		return -errno;
	if (ftruncate(g_shm_eng.shm_fd, (off_t)sizeof(struct zte_pon_shm)) < 0) {
		int err = -errno;
		close(g_shm_eng.shm_fd);
		g_shm_eng.shm_fd = -1;
		return err;
	}
	m = mmap(NULL, sizeof(struct zte_pon_shm), PROT_READ | PROT_WRITE,
		 MAP_SHARED, g_shm_eng.shm_fd, 0);
	if (m == MAP_FAILED) {
		int err = -errno;
		close(g_shm_eng.shm_fd);
		g_shm_eng.shm_fd = -1;
		return err;
	}
	g_shm_eng.map = (volatile struct zte_pon_shm *)m;
	memset(&g_shm_eng.stage, 0, sizeof(g_shm_eng.stage));
	g_shm_eng.stage.magic = ZTE_PON_SHM_MAGIC;
	g_shm_eng.stage.version = ZTE_PON_SHM_VERSION;
	g_shm_eng.stage.static_gen = 1U;
	g_shm_eng.stage.pid = (uint32_t)getpid();
	for (idx = 0; idx < ZTE_PON_SHM_HIST_LEN; idx++) {
		g_shm_eng.stage.rx_dbm_ring[idx] = ZTE_PON_SHM_DBM_INVALID;
		g_shm_eng.stage.tx_dbm_ring[idx] = ZTE_PON_SHM_DBM_INVALID;
	}

#ifdef __linux__
	g_shm_eng.nl_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
				 NETLINK_ROUTE);
	if (g_shm_eng.nl_fd >= 0) {
		struct sockaddr_nl snl;

		memset(&snl, 0, sizeof(snl));
		snl.nl_family = AF_NETLINK;
		snl.nl_groups = RTMGRP_LINK;
		if (bind(g_shm_eng.nl_fd, (struct sockaddr *)&snl, sizeof(snl)) < 0) {
			close(g_shm_eng.nl_fd);
			g_shm_eng.nl_fd = -1;
		}
	}
#endif

	zte_pond_shm_refresh(ctx, zte_mono_ms(), true);
	return 0;
}

int zte_pond_shm_netlink_fd(void)
{
	return g_shm_eng.nl_fd;
}

void zte_pond_shm_drain_netlink(struct zte_pond_ctx *ctx, uint64_t now_ms)
{
	char nlbuf[2048];
	bool saw_msg = false;

	if (g_shm_eng.nl_fd < 0)
		return;
	while (recv(g_shm_eng.nl_fd, nlbuf, sizeof(nlbuf), MSG_DONTWAIT) > 0)
		saw_msg = true;
	if (saw_msg)
		zte_pond_shm_refresh(ctx, now_ms, true);
}

uint64_t zte_pond_shm_next_due_ms(uint64_t now_ms)
{
	uint64_t viewer_ms, iv;

	if (!g_shm_eng.map)
		return now_ms + SHM_IDLE_INTERVAL_MS;
	viewer_ms = __atomic_load_n(&g_shm_eng.map->last_viewer_ms, __ATOMIC_RELAXED);
	iv = (viewer_ms > 0ULL && viewer_ms <= now_ms && now_ms - viewer_ms <= SHM_VIEWER_LEASE_MS) ?
	     SHM_FAST_INTERVAL_MS : SHM_IDLE_INTERVAL_MS;
	if (g_shm_eng.next_sample_ms == 0ULL)
		return now_ms;
	if (g_shm_eng.next_sample_ms > now_ms + iv)
		g_shm_eng.next_sample_ms = now_ms + iv;
	return g_shm_eng.next_sample_ms;
}

void zte_pond_shm_refresh(struct zte_pond_ctx *ctx, uint64_t now_ms, bool force)
{
	struct zte_pon_shm *st = &g_shm_eng.stage;
	struct zte_pon_info info;
	struct zte_pon_l2br_status l2st;
	uint64_t viewer_ms, iv;
	bool viewer_active, do_slow, have_drv = false, have_l2br = false;
	uint32_t new_hash;
	size_t used_mibs = 0U;

	if (!ctx || !g_shm_eng.map)
		return;

	viewer_ms = __atomic_load_n(&g_shm_eng.map->last_viewer_ms, __ATOMIC_RELAXED);
	viewer_active = (viewer_ms > 0ULL && viewer_ms <= now_ms && now_ms - viewer_ms <= SHM_VIEWER_LEASE_MS);
	iv = viewer_active ? SHM_FAST_INTERVAL_MS : SHM_IDLE_INTERVAL_MS;

	if (!force && g_shm_eng.next_sample_ms > 0ULL && now_ms < g_shm_eng.next_sample_ms)
		return;
	g_shm_eng.next_sample_ms = now_ms + iv;

	do_slow = force || g_shm_eng.last_slow_ms == 0ULL ||
		  (now_ms >= g_shm_eng.last_slow_ms +
		   (viewer_active ? SHM_SLOW_SUB_INTERVAL : SHM_IDLE_INTERVAL_MS));
	if (do_slow)
		g_shm_eng.last_slow_ms = now_ms;

	st->mono_ms = now_ms;
	st->sample_interval_ms = (uint32_t)iv;
	st->pid = (uint32_t)getpid();

	/* 1. Kernel /dev/zte-pon driver & D-13 L2BR ioctl snapshot */
	memset(&info, 0, sizeof(info));
	memset(&l2st, 0, sizeof(l2st));
	if (ctx->pon_fd >= 0 && ioctl(ctx->pon_fd, ZTE_PON_IOC_GET_INFO, &info) == 0) {
		have_drv = true;
		have_l2br = (ioctl(ctx->pon_fd, ZTE_PON_IOC_GET_L2BR, &l2st) == 0);
	} else {
		info.pon_mode = ctx->cfg.pon_mode;
		info.loid_auth_status = 0xffU;
	}

	st->drv_present = have_drv ? 1U : 0U;
	st->epon_fec_flags = have_drv ? zte_read_epon_fec(ctx->pon_fd, &info) : 0U;
	st->pon_mode_id = info.pon_mode;
	st->onu_state_num = info.onu_state;
	st->initialized = info.initialized ? 1U : 0U;
	st->tx_enabled = info.tx_enabled ? 1U : 0U;
	st->rx_los = (!have_drv || info.rx_los) ? 1U : 0U;
	st->bosa_opsd = info.bosa_opsd ? 1U : 0U;
	st->pll_locked = info.pll_locked ? 1U : 0U;
	st->cdr_locked = info.cdr_locked ? 1U : 0U;
	st->ds_synced = info.ds_synced ? 1U : 0U;
	st->keys_derived = info.keys_derived ? 1U : 0U;
	st->omci_mic_verified = info.omci_mic_verified ? 1U : 0U;
	st->service_ready = (info.service_ready || ctx->service_ready) ? 1U : 0U;
	st->regid_set = ctx->cfg.regid[0] ? 1U : 0U;
	st->loid_auth_status = info.loid_auth_status;
	st->omci_tx_mode = info.omci_tx_mode;
	st->omci_ik_mode = info.omci_ik_mode;
	st->onu_id = info.onu_id;
	st->eqd = info.eqd;
	st->drv_flow_count = info.flow_count;
	st->ploam_rx_cnt = info.ploam_rx_cnt;
	st->ploam_tx_cnt = info.ploam_tx_cnt;
	st->omci_rx_cnt = info.omci_rx_cnt;
	st->omci_tx_cnt = info.omci_tx_cnt;
	st->omci_fifo_recoveries = info.omci_fifo_recoveries;
	st->deactivate_cnt = info.deactivate_cnt;
	st->disable_sn_cnt = info.disable_sn_cnt;
	st->o5_stall_recoveries = info.o5_stall_recoveries;
	st->ugem_omcc_tx_pkts = info.ugem_omcc_tx_pkts;

	snprintf(st->mode_str, sizeof(st->mode_str), "%s", zte_mode_to_str(info.pon_mode));
	snprintf(st->onu_state_str, sizeof(st->onu_state_str), "%s",
		 have_drv ? zte_onu_state_str(info.onu_state, info.pon_mode) : "Driver Unloaded");
	if (!have_drv || info.onu_id >= 0x3feU)
		snprintf(st->onu_id_str, sizeof(st->onu_id_str), "-");
	else
		snprintf(st->onu_id_str, sizeof(st->onu_id_str), "%u (0x%03x)",
			 (unsigned int)info.onu_id, (unsigned int)info.onu_id);
	snprintf(st->pon_netdev, sizeof(st->pon_netdev), "%s", ctx->cfg.netdev);
	snprintf(st->active_sn, sizeof(st->active_sn), "%s",
		 info.sn[0] ? info.sn : ctx->cfg.sn);
	snprintf(st->active_loid, sizeof(st->active_loid), "%s",
		 info.loid[0] ? info.loid : ctx->cfg.loid);
	zte_bytes_to_hex(info.pon_tag, 8U, st->pon_tag_hex, false);
	if (!st->serdes_seq[0])
		snprintf(st->serdes_seq, sizeof(st->serdes_seq), "native");
	if (!st->init_stage[0])
		snprintf(st->init_stage, sizeof(st->init_stage), "ready");

	/* 2. zte-pond in-memory control plane state */
	st->pond_channel_avail = ctx->channel_available ? 1U : 0U;
	st->pond_loid_cfg = ctx->cfg.loid[0] ? 1U : 0U;
	st->pond_enh_sec = ctx->cfg.enh_sec_enable ? 1U : 0U;
	st->pond_enh_state = ctx->esc_auth_state;
	st->pond_msk_active = ctx->esc_msk_active ? 1U : 0U;
	st->pond_omcc_ver = ctx->cfg.omcc_ver;
	st->pond_auth_status = (int16_t)ctx->auth_status;
	st->active_alloc_id = ctx->active_alloc_id;
	st->active_gem_id = ctx->active_gem_id;
	for (size_t mi = 0; mi < ctx->mib_count; mi++) {
		if (ctx->mibs[mi].used)
			used_mibs++;
	}
	st->mib_count = (uint16_t)used_mibs;
	st->tcont_count = ctx->tcont_count;
	st->gem_port_count = ctx->gem_port_count;
	st->vlan_rule_count = ctx->vlan_rule_count;
	st->vlan_id_cnt = ctx->unicast_vid_cnt > 16U ? 16U : ctx->unicast_vid_cnt;
	st->mcast_vid_cnt = ctx->mcast_vid_cnt > 16U ? 16U : ctx->mcast_vid_cnt;
	memcpy(st->vlan_ids, ctx->unicast_vids, (size_t)st->vlan_id_cnt * sizeof(uint16_t));
	memcpy(st->mcast_vids, ctx->mcast_vids, (size_t)st->mcast_vid_cnt * sizeof(uint16_t));
	st->pond_rx_msgs = ctx->rx_messages;
	st->pond_tx_msgs = ctx->tx_messages;
	st->pond_parse_errs = ctx->parse_errors;
	snprintf(st->pond_version, sizeof(st->pond_version), "%s", ZTE_POND_VERSION);
	snprintf(st->pond_protocol, sizeof(st->pond_protocol), "%s",
		 zte_mode_is_epon(ctx->cfg.pon_mode) ? "oam" : "omci");
	snprintf(st->pond_state, sizeof(st->pond_state), "%s",
		 ctx->backend_state[0] ? ctx->backend_state : "idle");
	snprintf(st->pond_auth_meaning, sizeof(st->pond_auth_meaning), "%s",
		 zte_auth_meaning_str(ctx->auth_status));
	snprintf(st->pond_enh_mode, sizeof(st->pond_enh_mode), "%s",
		 zte_enh_mode_to_str(ctx->esc_active_mode));
	snprintf(st->olt_vendor_id, sizeof(st->olt_vendor_id), "%s", ctx->olt_vendor_id);
	snprintf(st->olt_equip_id, sizeof(st->olt_equip_id), "%s", ctx->olt_equipment_id);
	snprintf(st->olt_version, sizeof(st->olt_version), "%s", ctx->olt_version);

	/* 3. Redacted Factory Identity */
	st->fac_has_loid_pw = ctx->fac.loid_passwd[0] ? 1U : 0U;
	st->fac_has_regid = ctx->fac.regid[0] ? 1U : 0U;
	snprintf(st->fac_param_part, sizeof(st->fac_param_part), "%s",
		 ctx->fac.param_part[0] ? ctx->fac.param_part : "mtd3");
	snprintf(st->fac_model, sizeof(st->fac_model), "%s", ctx->fac.model);
	snprintf(st->fac_hw_ver, sizeof(st->fac_hw_ver), "%s", ctx->fac.hw_ver);
	snprintf(st->fac_sn, sizeof(st->fac_sn), "%s", ctx->fac.sn);
	snprintf(st->fac_vendor_id, sizeof(st->fac_vendor_id), "%s", ctx->fac.vendor_id);
	snprintf(st->fac_vssn, sizeof(st->fac_vssn), "%s", ctx->fac.vssn);
	snprintf(st->fac_mac, sizeof(st->fac_mac), "%s", ctx->fac.mac);
	snprintf(st->fac_loid, sizeof(st->fac_loid), "%s", ctx->fac.loid);

	/* 4. Provisioned Flows & D-13 L2 Bridge Slots */
	st->flow_count = (uint8_t)(ctx->flow_count > ZTE_PON_SHM_MAX_FLOWS ?
				   ZTE_PON_SHM_MAX_FLOWS : ctx->flow_count);
	for (uint8_t fi = 0; fi < st->flow_count; fi++) {
		st->flows[fi].alloc_id = ctx->flows[fi].alloc_id;
		st->flows[fi].gem_id = ctx->flows[fi].gem_id;
		st->flows[fi].uni_vid = ctx->flows[fi].uni_vid;
		st->flows[fi].ani_vid = ctx->flows[fi].ani_vid;
		st->flows[fi].vlan_act = ctx->flows[fi].vlan_act;
		st->flows[fi].pbit_mask = ctx->flows[fi].pbit_mask;
		st->flows[fi].multicast = ctx->flows[fi].multicast;
		st->flows[fi].aes_enable = ctx->flows[fi].aes_enable;
	}

	st->l2br_supported = have_l2br ? 1U : 0U;
	st->l2br_ppu_armed = l2st.ppu_armed ? 1U : 0U;
	st->l2br_fdb_hw = l2st.fdb_hw_programmed;
	st->l2br_fdb_used = l2st.fdb_cache_used;
	st->l2br_pon_rx_pkts = l2st.pon_sta_rx_pkts;
	st->l2br_pon_tx_pkts = l2st.pon_sta_tx_pkts;
	st->l2br_slot_count = 0U;
	if (have_l2br) {
		for (unsigned int si = 0; si < ZTE_PON_MAX_L2BR_SLOTS &&
		     st->l2br_slot_count < ZTE_PON_SHM_MAX_L2BR; si++) {
			const struct zte_pon_l2br_slot_info *src = &l2st.slots[si];
			struct zte_pon_shm_l2br_slot *dst;

			if (!src->active)
				continue;
			dst = &st->l2br_slots[st->l2br_slot_count++];
			memset(dst, 0, sizeof(*dst));
			dst->active = 1U;
			dst->vlan_filtered = src->vlan_filtered;
			dst->vlan_act = src->vlan_act;
			dst->pon_pcp = src->pon_pcp;
			dst->uni_vid = src->uni_vid;
			dst->wire_vid = src->wire_vid;
			dst->mcast_vid = src->mcast_vid;
			dst->lan_vid = src->lan_vid;
			dst->gem_id = src->gem_id;
			dst->usch_qid = src->usch_qid;
			dst->fdb_learned = src->fdb_learned;
			dst->fdb_hw_active = src->fdb_hw_active;
			dst->rx_pkts = src->drsmt_cnt[0];
			dst->tx_pkts = src->ugem_cnt[1];
			snprintf(dst->bridge, sizeof(dst->bridge), "%s", src->br_name);
			snprintf(dst->pon_ifname, sizeof(dst->pon_ifname), "%s", src->pon_ifname);
			snprintf(dst->mcast_ifname, sizeof(dst->mcast_ifname), "%s", src->mcast_ifname);
			snprintf(dst->lan_ports, sizeof(dst->lan_ports), "%.47s", src->lan_ports);
		}
	}

	/* 5. Optical DDM, FTTR (slow cadence), NPU/System & 6-Port Matrix */
	shm_sample_optical(ctx, st, do_slow);
	if (do_slow)
		shm_sample_fttr(st);
	shm_sample_npu_and_system(&g_shm_eng, st, do_slow);
	shm_sample_ports(&g_shm_eng, ctx->cfg.netdev, now_ms, st);
	shm_sample_zx201(st, ZTE_ZX201_SPI_ROOT, ETH_SYS_DIR "/zx279201_status");
	if (do_slow)
		shm_sample_pon_vlans(ctx->cfg.netdev, st);

	new_hash = shm_compute_static_hash(st);
	if (new_hash != g_shm_eng.last_static_hash) {
		g_shm_eng.last_static_hash = new_hash;
		st->static_gen++;
		if (st->static_gen == 0U)
			st->static_gen = 1U;
	}

	/* 6. Publish atomically via SeqLock without overwriting reader's last_viewer_ms */
	zte_pon_shm_write_begin(g_shm_eng.map);
	st->seq = __atomic_load_n(&g_shm_eng.map->seq, __ATOMIC_RELAXED);
	st->last_viewer_ms = __atomic_load_n(&g_shm_eng.map->last_viewer_ms, __ATOMIC_RELAXED);
	memcpy((void *)((uint8_t *)g_shm_eng.map + offsetof(struct zte_pon_shm, magic)),
	       (const uint8_t *)st + offsetof(struct zte_pon_shm, magic),
	       sizeof(*st) - offsetof(struct zte_pon_shm, magic));
	zte_pon_shm_write_end(g_shm_eng.map);
}

void zte_pond_shm_cleanup(void)
{
	if (g_shm_eng.nl_fd >= 0) {
		close(g_shm_eng.nl_fd);
		g_shm_eng.nl_fd = -1;
	}
	if (g_shm_eng.map) {
		munmap((void *)g_shm_eng.map, sizeof(struct zte_pon_shm));
		g_shm_eng.map = NULL;
	}
	if (g_shm_eng.shm_fd >= 0) {
		close(g_shm_eng.shm_fd);
		g_shm_eng.shm_fd = -1;
		unlink(ZTE_PON_SHM_PATH);
	}
}
