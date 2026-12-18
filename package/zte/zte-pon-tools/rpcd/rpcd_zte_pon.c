/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * In-process native rpcd C plugin (/usr/lib/rpcd/zte-pon.so) for LuCI v4.
 * Reads /var/run/zte-pon.shm directly inside rpcd via C11 SeqLock mmap:
 *   - 0 fork/exec subprocesses per poll
 *   - < 0.20 ms ubus RPC response time
 *   - Delta static_gen protocol (~480 B steady tick vs ~16 KB full dump)
 *   - Atomic viewer heartbeat waking zte-pond 2s sampling on demand
 *
 * Compiled by the package Makefile with -std=c11 and no feature-test macro, so
 * clock_gettime()/CLOCK_MONOTONIC would stay hidden behind musl's
 * __POSIX_VISIBLE guard. Declare _GNU_SOURCE before the first system header.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include <rpcd/plugin.h>
#include <libubox/blobmsg_json.h>
#include <json-c/json.h>
#include "zram_stats.h"

#include "zte_pon_shm.h"

enum {
	RPC_TICK_GEN,
	__RPC_TICK_MAX,
};

static const struct blobmsg_policy rpc_tick_policy[__RPC_TICK_MAX] = {
	[RPC_TICK_GEN] = { .name = "gen", .type = BLOBMSG_TYPE_INT32 },
};

static struct blob_buf g_rbuf;
static int g_shm_fd = -1;
static bool g_shm_writable;
static volatile struct zte_pon_shm *g_shm_map = NULL;
static ino_t g_shm_ino = 0;

static uint64_t rpc_mono_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static volatile struct zte_pon_shm *rpc_ensure_shm(void)
{
	struct stat sb;
	void *m;
	int fd;

	if (g_shm_map) {
		if (stat(ZTE_PON_SHM_PATH, &sb) == 0 && sb.st_ino == g_shm_ino &&
		    (size_t)sb.st_size >= sizeof(struct zte_pon_shm))
			return g_shm_map;
		munmap((void *)g_shm_map, sizeof(struct zte_pon_shm));
		g_shm_map = NULL;
		if (g_shm_fd >= 0) {
			close(g_shm_fd);
			g_shm_fd = -1;
		}
	}

	fd = open(ZTE_PON_SHM_PATH, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		fd = open(ZTE_PON_SHM_PATH, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return NULL;
	if (fstat(fd, &sb) != 0 || (size_t)sb.st_size < sizeof(struct zte_pon_shm)) {
		close(fd);
		return NULL;
	}
	m = mmap(NULL, sizeof(struct zte_pon_shm), PROT_READ | PROT_WRITE,
		 MAP_SHARED, fd, 0);
	g_shm_writable = m != MAP_FAILED;
	if (m == MAP_FAILED)
		m = mmap(NULL, sizeof(struct zte_pon_shm), PROT_READ,
			 MAP_SHARED, fd, 0);
	if (m == MAP_FAILED) {
		close(fd);
		return NULL;
	}
	g_shm_fd = fd;
	g_shm_ino = sb.st_ino;
	g_shm_map = (volatile struct zte_pon_shm *)m;
	return g_shm_map;
}

static void rpc_add_null(struct blob_buf *b, const char *name)
{
	blobmsg_add_field(b, BLOBMSG_TYPE_UNSPEC, name, NULL, 0);
}

static void rpc_link_flag(const char *name, bool valid, bool up)
{
	if (valid)
		blobmsg_add_u8(&g_rbuf, name, up);
	else
		rpc_add_null(&g_rbuf, name);
}

static const char *rpc_vlan_act_str(uint8_t act)
{
	switch (act) {
	case 1:
		return "translate";
	case 2:
		return "push_ani";
	default:
		return "pass";
	}
}

static int rpc_emit_shm_payload(struct ubus_context *ctx,
				struct ubus_request_data *req,
				uint32_t client_gen, bool force_full)
{
	volatile struct zte_pon_shm *shm = rpc_ensure_shm();
	struct zte_pon_shm snap;
	uint64_t t0_ns = 0, t1_ns = 0;
	struct timespec ts0, ts1;
	bool full;
	void *tbl, *sub, *arr;

	if (clock_gettime(CLOCK_MONOTONIC, &ts0) == 0)
		t0_ns = (uint64_t)ts0.tv_sec * 1000000000ULL + (uint64_t)ts0.tv_nsec;

	blob_buf_init(&g_rbuf, 0);

	/* Reject abandoned snapshots after a crash. Allow two idle periods. */
	if (!shm || !zte_pon_shm_read_snapshot(shm, &snap) ||
	    !snap.mono_ms || rpc_mono_ms() - snap.mono_ms > 60000ULL) {
		blobmsg_add_u8(&g_rbuf, "ok", 0);
		blobmsg_add_string(&g_rbuf, "error", "shm_unavailable");
		return ubus_send_reply(ctx, req, g_rbuf.head);
	}

	/* Touch atomic viewer lease so zte-pond runs 2s live sampling while UI is open */
	if (g_shm_writable)
		__atomic_store_n(&shm->last_viewer_ms, rpc_mono_ms(), __ATOMIC_RELAXED);

	full = force_full || client_gen == 0U || client_gen != snap.static_gen;

	blobmsg_add_u8(&g_rbuf, "ok", 1);
	blobmsg_add_u8(&g_rbuf, "delta", !full);
	blobmsg_add_string(&g_rbuf, "engine", "shm-seqlock-v4");
	blobmsg_add_u32(&g_rbuf, "static_gen", snap.static_gen);
	blobmsg_add_u32(&g_rbuf, "seq", snap.seq);
	blobmsg_add_u64(&g_rbuf, "mono_ms", snap.mono_ms);
	blobmsg_add_u32(&g_rbuf, "sample_interval_ms", snap.sample_interval_ms);

	/* 1. Driver live status */
	tbl = blobmsg_open_table(&g_rbuf, "driver");
	blobmsg_add_u8(&g_rbuf, "present", snap.drv_present != 0U);
	if (snap.epon_fec_flags & ZTE_EPON_FEC_VALID) {
		blobmsg_add_u8(&g_rbuf, "fec_rx_en", !!(snap.epon_fec_flags & ZTE_EPON_FEC_RX));
		blobmsg_add_u8(&g_rbuf, "fec_tx_en", !!(snap.epon_fec_flags & ZTE_EPON_FEC_TX));
	}
	blobmsg_add_string(&g_rbuf, "mode", snap.mode_str);
	blobmsg_add_u32(&g_rbuf, "mode_id", snap.pon_mode_id);
	blobmsg_add_string(&g_rbuf, "onu_state", snap.onu_state_str);
	blobmsg_add_u32(&g_rbuf, "onu_state_num", snap.onu_state_num);
	blobmsg_add_string(&g_rbuf, "tx_enabled", snap.tx_enabled ? "1" : "0");
	blobmsg_add_string(&g_rbuf, "rx_los", snap.rx_los ? "1" : "0");
	blobmsg_add_string(&g_rbuf, "bosa_opsd", snap.bosa_opsd ? "1" : "0");
	blobmsg_add_string(&g_rbuf, "pll_locked", snap.pll_locked ? "1" : "0");
	blobmsg_add_string(&g_rbuf, "cdr_locked", snap.cdr_locked ? "1" : "0");
	blobmsg_add_string(&g_rbuf, "ds_synced", snap.ds_synced ? "1" : "0");
	blobmsg_add_string(&g_rbuf, "keys_derived", snap.keys_derived ? "1" : "0");
	blobmsg_add_string(&g_rbuf, "omci_mic_verified", snap.omci_mic_verified ? "1" : "0");
	blobmsg_add_string(&g_rbuf, "service_ready", snap.service_ready ? "1" : "0");
	if (snap.loid_auth_status != 0xffU) {
		char abuf[8];
		snprintf(abuf, sizeof(abuf), "%u", (unsigned int)snap.loid_auth_status);
		blobmsg_add_string(&g_rbuf, "loid_auth_status", abuf);
	} else {
		blobmsg_add_string(&g_rbuf, "loid_auth_status", "");
	}
	blobmsg_add_string(&g_rbuf, "onu_id", snap.onu_id_str);
	blobmsg_add_u32(&g_rbuf, "eqd", snap.eqd);
	blobmsg_add_u32(&g_rbuf, "ploam_rx_cnt", snap.ploam_rx_cnt);
	blobmsg_add_u32(&g_rbuf, "ploam_tx_cnt", snap.ploam_tx_cnt);
	blobmsg_add_u32(&g_rbuf, "omci_rx_cnt", snap.omci_rx_cnt);
	blobmsg_add_u32(&g_rbuf, "omci_tx_cnt", snap.omci_tx_cnt);
	blobmsg_add_u32(&g_rbuf, "o5_stall_recoveries", snap.o5_stall_recoveries);
	blobmsg_add_u32(&g_rbuf, "deactivate_cnt", snap.deactivate_cnt);
	if (full) {
		blobmsg_add_string(&g_rbuf, "sn", snap.active_sn);
		blobmsg_add_string(&g_rbuf, "loid", snap.active_loid);
		blobmsg_add_string(&g_rbuf, "pon_tag", snap.pon_tag_hex);
		blobmsg_add_string(&g_rbuf, "serdes_sequence", snap.serdes_seq);
		blobmsg_add_u32(&g_rbuf, "omci_tx_mode", snap.omci_tx_mode);
		blobmsg_add_u32(&g_rbuf, "omci_ik_mode", snap.omci_ik_mode);
	}
	blobmsg_close_table(&g_rbuf, tbl);

	/* 2. zte-pond control plane */
	tbl = blobmsg_open_table(&g_rbuf, "pond");
	blobmsg_add_string(&g_rbuf, "version", snap.pond_version);
	blobmsg_add_string(&g_rbuf, "protocol", snap.pond_protocol);
	blobmsg_add_string(&g_rbuf, "pon_netdev", snap.pon_netdev);
	blobmsg_add_string(&g_rbuf, "backend_state", snap.pond_state);
	blobmsg_add_u8(&g_rbuf, "loid_configured", snap.pond_loid_cfg != 0U);
	if (snap.pond_auth_status >= 0)
		blobmsg_add_u32(&g_rbuf, "authentication_status", (uint32_t)snap.pond_auth_status);
	else
		rpc_add_null(&g_rbuf, "authentication_status");
	blobmsg_add_string(&g_rbuf, "authentication_meaning", snap.pond_auth_meaning);
	blobmsg_add_string(&g_rbuf, "olt_vendor_id", snap.olt_vendor_id);
	if (snap.active_alloc_id)
		blobmsg_add_u32(&g_rbuf, "active_alloc_id", snap.active_alloc_id);
	else
		rpc_add_null(&g_rbuf, "active_alloc_id");
	if (snap.active_gem_id)
		blobmsg_add_u32(&g_rbuf, "active_gem_id", snap.active_gem_id);
	else
		rpc_add_null(&g_rbuf, "active_gem_id");
	blobmsg_add_u32(&g_rbuf, "mib_count", snap.mib_count);
	blobmsg_add_u32(&g_rbuf, "tcont_count", snap.tcont_count);
	blobmsg_add_u32(&g_rbuf, "gem_port_count", snap.gem_port_count);
	blobmsg_add_u32(&g_rbuf, "vlan_rule_count", snap.vlan_rule_count);
	blobmsg_add_u64(&g_rbuf, "parse_errors", snap.pond_parse_errs);
	arr = blobmsg_open_array(&g_rbuf, "vlan_ids");
	for (uint8_t k = 0; k < snap.vlan_id_cnt && k < 16U; k++)
		blobmsg_add_u32(&g_rbuf, NULL, snap.vlan_ids[k]);
	blobmsg_close_array(&g_rbuf, arr);
	blobmsg_close_table(&g_rbuf, tbl);

	/* 3. Upstream Optical DDM + 60-point circular sparkline */
	tbl = blobmsg_open_table(&g_rbuf, "optical");
	blobmsg_add_string(&g_rbuf, "i2c_bus", snap.opt_i2c_bus);
	blobmsg_add_string(&g_rbuf, "chip", snap.opt_chip);
	blobmsg_add_string(&g_rbuf, "calib_partition", snap.opt_calib_part);
	blobmsg_add_string(&g_rbuf, "calib_status", snap.opt_calib_status);
	blobmsg_add_u32(&g_rbuf, "calib_bytes", snap.opt_calib_bytes);
	blobmsg_add_u8(&g_rbuf, "calib_busy", snap.opt_calib_busy != 0U);
	if (snap.opt_valid_ddm) {
		blobmsg_add_double(&g_rbuf, "temp_c", (double)snap.opt_temp_x100 / 100.0);
		blobmsg_add_double(&g_rbuf, "vcc_v", (double)snap.opt_vcc_mv / 1000.0);
		blobmsg_add_double(&g_rbuf, "tx_bias_ma", (double)snap.opt_bias_ua10 / 100.0);
		blobmsg_add_double(&g_rbuf, "tx_power_dbm", (double)snap.opt_tx_dbm_x100 / 100.0);
		blobmsg_add_double(&g_rbuf, "rx_power_dbm", (double)snap.opt_rx_dbm_x100 / 100.0);
	} else {
		rpc_add_null(&g_rbuf, "temp_c");
		rpc_add_null(&g_rbuf, "vcc_v");
		rpc_add_null(&g_rbuf, "tx_bias_ma");
		rpc_add_null(&g_rbuf, "tx_power_dbm");
		rpc_add_null(&g_rbuf, "rx_power_dbm");
	}
	if (full && snap.opt_ring_count > 0U) {
		uint16_t cnt = snap.opt_ring_count > ZTE_PON_SHM_HIST_LEN ?
			       ZTE_PON_SHM_HIST_LEN : snap.opt_ring_count;
		uint16_t start = (uint16_t)((snap.opt_ring_head + ZTE_PON_SHM_HIST_LEN - cnt) %
					    ZTE_PON_SHM_HIST_LEN);

		arr = blobmsg_open_array(&g_rbuf, "rx_history_dbm");
		for (uint16_t k = 0; k < cnt; k++) {
			uint16_t pos = (uint16_t)((start + k) % ZTE_PON_SHM_HIST_LEN);
			int16_t rv = snap.rx_dbm_ring[pos];

			if (rv != ZTE_PON_SHM_DBM_INVALID)
				blobmsg_add_double(&g_rbuf, NULL, (double)rv / 100.0);
		}
		blobmsg_close_array(&g_rbuf, arr);
	}
	blobmsg_close_table(&g_rbuf, tbl);

	/* 4. NPU Offload + System Telemetry + 6-Port Matrix with live rx_bps/tx_bps */
	tbl = blobmsg_open_table(&g_rbuf, "npu");
	sub = blobmsg_open_table(&g_rbuf, "offload");
	blobmsg_add_u8(&g_rbuf, "flow_offloading", snap.npu_flow_offload != 0U);
	blobmsg_add_u8(&g_rbuf, "flow_offloading_hw", snap.npu_flow_offload_hw != 0U);
	blobmsg_add_u32(&g_rbuf, "fullcone", snap.npu_fullcone);
	blobmsg_add_u8(&g_rbuf, "ready", snap.npu_ready != 0U);
	blobmsg_add_u32(&g_rbuf, "api", snap.npu_api);
	blobmsg_add_u32(&g_rbuf, "ddr_mb", snap.npu_ddr_mb);
	blobmsg_add_u32(&g_rbuf, "seddr_mb", snap.npu_seddr_mb);
	if (snap.npu_zcam_used != UINT32_MAX)
		blobmsg_add_u32(&g_rbuf, "zcam_used", snap.npu_zcam_used);
	else
		rpc_add_null(&g_rbuf, "zcam_used");
	if (snap.npu_conntrack_total != UINT32_MAX)
		blobmsg_add_u32(&g_rbuf, "conntrack_total", snap.npu_conntrack_total);
	if (snap.npu_conntrack_offload != UINT32_MAX)
		blobmsg_add_u32(&g_rbuf, "conntrack_offload", snap.npu_conntrack_offload);
	blobmsg_add_u8(&g_rbuf, "qos_enabled", snap.npu_qos_enabled != 0U);
	blobmsg_add_u8(&g_rbuf, "l2br_armed", snap.npu_l2br_armed != 0U);
	blobmsg_add_string(&g_rbuf, "tcp_cc", snap.npu_tcp_cc);
	blobmsg_add_string(&g_rbuf, "wan_ports", snap.npu_wan_ports);
	const uint16_t links = snap.npu_zx201_flags;
	const struct zte_pon_shm_port *lan1 = &snap.ports[ZTE_ZX201_LAN1_INDEX];

	rpc_link_flag("zx279201_ready", links & ZTE_ZX201_READY_VALID, snap.npu_zx201_ready);
	blobmsg_add_string(&g_rbuf, "zx279201_chip_id", snap.npu_zx201_id);
	rpc_link_flag("zx279201_10g_link", links & ZTE_ZX201_CPU_VALID, snap.npu_zx201_10g_link);
	rpc_link_flag("zx279201_2500basex_link", links & ZTE_ZX201_XMAC3_VALID, links & ZTE_ZX201_XMAC3_UP);
	rpc_link_flag("zx279201_phy_link", links & ZTE_ZX201_PHY_VALID, snap.npu_zx201_phy_link);
	if ((links & ZTE_ZX201_SPI_LINKS) && lan1->speed_mbps > 0)
		blobmsg_add_u32(&g_rbuf, "zx279201_speed_mbps", (uint32_t)lan1->speed_mbps);
	else
		rpc_add_null(&g_rbuf, "zx279201_speed_mbps");
	if ((links & ZTE_ZX201_SPI_LINKS) && lan1->duplex[0])
		blobmsg_add_string(&g_rbuf, "zx279201_duplex", lan1->duplex);
	else
		rpc_add_null(&g_rbuf, "zx279201_duplex");
	blobmsg_close_table(&g_rbuf, sub);

	sub = blobmsg_open_table(&g_rbuf, "system");
	blobmsg_add_u32(&g_rbuf, "cpu_cur_khz", snap.sys_cpu_cur_khz);
	blobmsg_add_u32(&g_rbuf, "cpu_max_khz", snap.sys_cpu_max_khz);
	blobmsg_add_string(&g_rbuf, "cpu_gov", snap.sys_cpu_gov);
	if (snap.sys_temp_cpu_x10 > -1000)
		blobmsg_add_double(&g_rbuf, "temp_cpu_c", (double)snap.sys_temp_cpu_x10 / 10.0);
	else
		rpc_add_null(&g_rbuf, "temp_cpu_c");
	if (snap.sys_temp_wifi24_x10 > -1000)
		blobmsg_add_double(&g_rbuf, "temp_wifi24_c", (double)snap.sys_temp_wifi24_x10 / 10.0);
	else
		rpc_add_null(&g_rbuf, "temp_wifi24_c");
	if (snap.sys_temp_wifi5_x10 > -1000)
		blobmsg_add_double(&g_rbuf, "temp_wifi5_c", (double)snap.sys_temp_wifi5_x10 / 10.0);
	else
		rpc_add_null(&g_rbuf, "temp_wifi5_c");
	blobmsg_add_u32(&g_rbuf, "mem_total_kb", snap.sys_mem_total_kb);
	blobmsg_add_u32(&g_rbuf, "mem_used_kb", snap.sys_mem_used_kb);
	blobmsg_add_u32(&g_rbuf, "mem_avail_kb", snap.sys_mem_avail_kb);
	blobmsg_add_u32(&g_rbuf, "zram_total_kb", snap.sys_zram_total_kb);
	blobmsg_add_u32(&g_rbuf, "zram_used_kb", snap.sys_zram_used_kb);
	blobmsg_add_string(&g_rbuf, "load1", snap.sys_load1);
	blobmsg_add_u32(&g_rbuf, "uptime_sec", snap.sys_uptime_sec);
	blobmsg_close_table(&g_rbuf, sub);

	arr = blobmsg_open_array(&g_rbuf, "ports");
	for (uint8_t k = 0; k < snap.port_count && k < ZTE_PON_SHM_MAX_PORTS; k++) {
		const struct zte_pon_shm_port *pt = &snap.ports[k];

		if (!pt->present)
			continue;
		sub = blobmsg_open_table(&g_rbuf, NULL);
		blobmsg_add_string(&g_rbuf, "name", pt->name);
		blobmsg_add_string(&g_rbuf, "cap", pt->cap);
		rpc_link_flag("up", k != ZTE_ZX201_LAN1_INDEX ||
			      !(links & ZTE_ZX201_SPI_LINKS) || (links & ZTE_ZX201_PHY_VALID), pt->up);
		blobmsg_add_u32(&g_rbuf, "speed", pt->speed_mbps > 0 ? (uint32_t)pt->speed_mbps : 0U);
		blobmsg_add_string(&g_rbuf, "duplex", pt->duplex);
		blobmsg_add_string(&g_rbuf, "operstate", pt->operstate);
		blobmsg_add_u64(&g_rbuf, "rx_bytes", pt->rx_bytes);
		blobmsg_add_u64(&g_rbuf, "tx_bytes", pt->tx_bytes);
		blobmsg_add_u64(&g_rbuf, "rx_bps", pt->rx_bps);
		blobmsg_add_u64(&g_rbuf, "tx_bps", pt->tx_bps);
		blobmsg_close_table(&g_rbuf, sub);
	}
	blobmsg_close_array(&g_rbuf, arr);
	blobmsg_close_table(&g_rbuf, tbl);

	/* 5. FTTR Downstream Mini-OLT */
	if (snap.fttr_present) {
		uint16_t flags = snap.fttr_flags;
		bool counts = (flags & ZTE_FTTR_COUNTS_VALID) && snap.fttr_onu_online <= snap.fttr_onu_total;
		char hex_buf[24];
		char chip_hex[16], die_hex[16], addr_hex[12];

		snprintf(chip_hex, sizeof(chip_hex), "0x%08x", snap.fttr_zx201_chip_id);
		snprintf(die_hex, sizeof(die_hex), "0x%08x", snap.fttr_die_temp_raw);
		snprintf(addr_hex, sizeof(addr_hex), "0x%02x", snap.fttr_bosa_addr);
		for (int b = 0; b < 10; b++)
			snprintf(hex_buf + b * 2, 3, "%02x", snap.fttr_raw_ddm[b]);

		tbl = blobmsg_open_table(&g_rbuf, "fttr");
		blobmsg_add_u8(&g_rbuf, "present", 1);
		blobmsg_add_string(&g_rbuf, "mode", snap.fttr_mode);
		blobmsg_add_string(&g_rbuf, "miniolt_phase", snap.fttr_phase);
		blobmsg_add_u8(&g_rbuf, "onu_counts_valid", counts);
		if (counts) {
			blobmsg_add_u32(&g_rbuf, "onu_online", snap.fttr_onu_online);
			blobmsg_add_u32(&g_rbuf, "onu_total", snap.fttr_onu_total);
		} else {
			rpc_add_null(&g_rbuf, "onu_online");
			rpc_add_null(&g_rbuf, "onu_total");
		}

		sub = blobmsg_open_table(&g_rbuf, "zx279201");
		rpc_link_flag("ready", flags & ZTE_FTTR_READY_VALID, snap.fttr_zx201_ready);
		rpc_link_flag("tx_disable", flags & ZTE_FTTR_TX_VALID, snap.fttr_tx_disable);
		rpc_link_flag("serdes_enabled", flags & ZTE_FTTR_SERDES_VALID, flags & ZTE_FTTR_ENABLED);
		rpc_link_flag("pll_locked", flags & ZTE_FTTR_SERDES_VALID, flags & ZTE_FTTR_PLL_LOCKED);
		rpc_link_flag("rx_los", flags & ZTE_FTTR_SERDES_VALID, flags & ZTE_FTTR_RX_LOS);
		rpc_link_flag("cdr_locked", flags & ZTE_FTTR_SERDES_VALID, flags & ZTE_FTTR_CDR_LOCKED);
		rpc_link_flag("urxr_init_done", flags & ZTE_FTTR_GPON_VALID, flags & ZTE_FTTR_URXR_DONE);
		rpc_link_flag("udbr_init_done", flags & ZTE_FTTR_GPON_VALID, flags & ZTE_FTTR_UDBR_DONE);
		if (snap.fttr_zx201_chip_id)
			blobmsg_add_string(&g_rbuf, "chip_id", chip_hex);
		else
			rpc_add_null(&g_rbuf, "chip_id");
		if (flags & ZTE_FTTR_READY_VALID) {
			blobmsg_add_u8(&g_rbuf, "pon_abs", snap.fttr_pon_abs != 0U);
			blobmsg_add_u8(&g_rbuf, "bob_reset_n", snap.fttr_bob_rst_n != 0U);
			blobmsg_add_u8(&g_rbuf, "fttr_ctrl_en", snap.fttr_ctrl_en != 0U);
			blobmsg_add_string(&g_rbuf, "die_temp_raw", die_hex);
		}
		blobmsg_close_table(&g_rbuf, sub);

		sub = blobmsg_open_table(&g_rbuf, "bosa");
		blobmsg_add_u8(&g_rbuf, "present", snap.fttr_bosa_present != 0U);
		blobmsg_add_u32(&g_rbuf, "i2c_bus", snap.fttr_bosa_bus);
		blobmsg_add_string(&g_rbuf, "i2c_addr", addr_hex);
		blobmsg_add_string(&g_rbuf, "chip", snap.fttr_bosa_present ? snap.fttr_bosa_chip : "");
		blobmsg_add_u8(&g_rbuf, "calibrated", snap.fttr_bosa_calibrated != 0U);
		blobmsg_add_string(&g_rbuf, "calib_partition", snap.fttr_calib_part);
		blobmsg_add_string(&g_rbuf, "raw_ddm_hex", snap.fttr_bosa_present ? hex_buf : "");
		blobmsg_add_u8(&g_rbuf, "valid_ddm", snap.fttr_bosa_valid_ddm != 0U);
		if (snap.fttr_bosa_valid_ddm) {
			blobmsg_add_double(&g_rbuf, "temp_c", (double)snap.fttr_temp_x100 / 100.0);
			blobmsg_add_double(&g_rbuf, "vcc_v", (double)snap.fttr_vcc_mv / 1000.0);
			blobmsg_add_double(&g_rbuf, "tx_bias_ma", (double)snap.fttr_bias_ua10 / 100.0);
			blobmsg_add_double(&g_rbuf, "tx_power_dbm", (double)snap.fttr_tx_dbm_x100 / 100.0);
			blobmsg_add_double(&g_rbuf, "rx_power_dbm", (double)snap.fttr_rx_dbm_x100 / 100.0);
		}
		blobmsg_close_table(&g_rbuf, sub);
		blobmsg_close_table(&g_rbuf, tbl);
	}

	/* 6. Static/Topology blocks (omitted on steady delta ticks when static_gen matches!) */
	if (full) {
		tbl = blobmsg_open_table(&g_rbuf, "factory");
		blobmsg_add_string(&g_rbuf, "param_partition", snap.fac_param_part);
		blobmsg_add_string(&g_rbuf, "model", snap.fac_model);
		blobmsg_add_string(&g_rbuf, "hw_ver", snap.fac_hw_ver);
		blobmsg_add_string(&g_rbuf, "sn", snap.fac_sn);
		blobmsg_add_string(&g_rbuf, "vendor_id", snap.fac_vendor_id);
		blobmsg_add_string(&g_rbuf, "vssn", snap.fac_vssn);
		blobmsg_add_string(&g_rbuf, "mac", snap.fac_mac);
		blobmsg_add_string(&g_rbuf, "loid", snap.fac_loid);
		blobmsg_add_u8(&g_rbuf, "has_loid_password", snap.fac_has_loid_pw != 0U);
		blobmsg_close_table(&g_rbuf, tbl);

		tbl = blobmsg_open_table(&g_rbuf, "netdevs");
		sub = blobmsg_open_table(&g_rbuf, "pon");
		blobmsg_add_string(&g_rbuf, "name", snap.pon_netdev);
		blobmsg_add_u8(&g_rbuf, "present", snap.ports[0].present != 0U);
		blobmsg_add_u32(&g_rbuf, "carrier", snap.ports[0].up ? 1U : 0U);
		blobmsg_add_string(&g_rbuf, "operstate", snap.ports[0].operstate);
		blobmsg_add_u64(&g_rbuf, "rx_bytes", snap.ports[0].rx_bytes);
		blobmsg_add_u64(&g_rbuf, "tx_bytes", snap.ports[0].tx_bytes);
		blobmsg_close_table(&g_rbuf, sub);

		arr = blobmsg_open_array(&g_rbuf, "vlans");
		for (uint8_t k = 0; k < snap.vlan_count && k < ZTE_PON_SHM_MAX_VLANS; k++) {
			const struct zte_pon_shm_vlan *v = &snap.vlans[k];

			sub = blobmsg_open_table(&g_rbuf, NULL);
			blobmsg_add_string(&g_rbuf, "name", v->name);
			blobmsg_add_u8(&g_rbuf, "present", v->present != 0U);
			blobmsg_add_u32(&g_rbuf, "carrier", v->carrier);
			blobmsg_add_string(&g_rbuf, "operstate", v->operstate);
			blobmsg_add_u64(&g_rbuf, "rx_packets", v->rx_packets);
			blobmsg_add_u64(&g_rbuf, "rx_bytes", v->rx_bytes);
			blobmsg_add_u64(&g_rbuf, "tx_packets", v->tx_packets);
			blobmsg_add_u64(&g_rbuf, "tx_bytes", v->tx_bytes);
			blobmsg_close_table(&g_rbuf, sub);
		}
		blobmsg_close_array(&g_rbuf, arr);
		blobmsg_close_table(&g_rbuf, tbl);

		tbl = blobmsg_open_table(&g_rbuf, "datapath");
		blobmsg_add_u8(&g_rbuf, "service_ready", snap.service_ready != 0U);
		blobmsg_add_u32(&g_rbuf, "count", snap.flow_count);
		arr = blobmsg_open_array(&g_rbuf, "candidates");
		for (uint8_t k = 0; k < snap.flow_count && k < ZTE_PON_SHM_MAX_FLOWS; k++) {
			const struct zte_pon_shm_flow *f = &snap.flows[k];

			sub = blobmsg_open_table(&g_rbuf, NULL);
			blobmsg_add_u32(&g_rbuf, "alloc_id", f->alloc_id);
			blobmsg_add_u32(&g_rbuf, "gem_id", f->gem_id);
			blobmsg_add_u32(&g_rbuf, "uni_vid", f->uni_vid);
			blobmsg_add_u32(&g_rbuf, "ani_vid", f->ani_vid);
			blobmsg_add_string(&g_rbuf, "vlan_act_str", rpc_vlan_act_str(f->vlan_act));
			blobmsg_add_u32(&g_rbuf, "pbit_mask", f->pbit_mask);
			blobmsg_add_u8(&g_rbuf, "multicast", f->multicast != 0U);
			blobmsg_add_u8(&g_rbuf, "aes_enable", f->aes_enable != 0U);
			blobmsg_close_table(&g_rbuf, sub);
		}
		blobmsg_close_array(&g_rbuf, arr);
		blobmsg_close_table(&g_rbuf, tbl);

		tbl = blobmsg_open_table(&g_rbuf, "l2br");
		blobmsg_add_u8(&g_rbuf, "supported", snap.l2br_supported != 0U);
		blobmsg_add_u8(&g_rbuf, "ppu_armed", snap.l2br_ppu_armed != 0U);
		blobmsg_add_u32(&g_rbuf, "fdb_hw_programmed", snap.l2br_fdb_hw);
		blobmsg_add_u32(&g_rbuf, "fdb_cache_used", snap.l2br_fdb_used);
		blobmsg_add_u32(&g_rbuf, "pon_sta_rx_pkts", snap.l2br_pon_rx_pkts);
		blobmsg_add_u32(&g_rbuf, "pon_sta_tx_pkts", snap.l2br_pon_tx_pkts);
		arr = blobmsg_open_array(&g_rbuf, "slots");
		for (uint8_t k = 0; k < snap.l2br_slot_count && k < ZTE_PON_SHM_MAX_L2BR; k++) {
			const struct zte_pon_shm_l2br_slot *s = &snap.l2br_slots[k];

			sub = blobmsg_open_table(&g_rbuf, NULL);
			blobmsg_add_string(&g_rbuf, "bridge", s->bridge);
			blobmsg_add_string(&g_rbuf, "pon_ifname", s->pon_ifname);
			blobmsg_add_string(&g_rbuf, "mcast_ifname", s->mcast_ifname);
			blobmsg_add_string(&g_rbuf, "lan_ports", s->lan_ports);
			blobmsg_add_u32(&g_rbuf, "uni_vid", s->uni_vid);
			blobmsg_add_u32(&g_rbuf, "wire_vid", s->wire_vid);
			blobmsg_add_u32(&g_rbuf, "gem_id", s->gem_id);
			blobmsg_add_u32(&g_rbuf, "usch_qid", s->usch_qid);
			blobmsg_add_u32(&g_rbuf, "fdb_hw_active", s->fdb_hw_active);
			blobmsg_add_u32(&g_rbuf, "fdb_learned", s->fdb_learned);
			blobmsg_add_u32(&g_rbuf, "rx_pkts", s->rx_pkts);
			blobmsg_add_u32(&g_rbuf, "tx_pkts", s->tx_pkts);
			blobmsg_close_table(&g_rbuf, sub);
		}
		blobmsg_close_array(&g_rbuf, arr);
		blobmsg_close_table(&g_rbuf, tbl);
	}

	if (clock_gettime(CLOCK_MONOTONIC, &ts1) == 0) {
		t1_ns = (uint64_t)ts1.tv_sec * 1000000000ULL + (uint64_t)ts1.tv_nsec;
		if (t1_ns >= t0_ns)
			blobmsg_add_u32(&g_rbuf, "rpc_us",
					(uint32_t)((t1_ns - t0_ns + 500ULL) / 1000ULL));
	}

	return ubus_send_reply(ctx, req, g_rbuf.head);
}

static int rpc_zte_pon_tick(struct ubus_context *ctx, struct ubus_object *obj,
			    struct ubus_request_data *req, const char *method,
			    struct blob_attr *msg)
{
	struct blob_attr *tb[__RPC_TICK_MAX];
	uint32_t client_gen = 0U;

	(void)obj;
	(void)method;
	blobmsg_parse(rpc_tick_policy, __RPC_TICK_MAX, tb,
		      blob_data(msg), blob_len(msg));
	if (tb[RPC_TICK_GEN])
		client_gen = blobmsg_get_u32(tb[RPC_TICK_GEN]);
	return rpc_emit_shm_payload(ctx, req, client_gen, false);
}

static int rpc_zte_pon_snapshot(struct ubus_context *ctx, struct ubus_object *obj,
				struct ubus_request_data *req, const char *method,
				struct blob_attr *msg)
{
	(void)obj;
	(void)method;
	(void)msg;
	return rpc_emit_shm_payload(ctx, req, 0U, true);
}

/* Keep rpcd globals private to this translation unit. The modules share one
 * scratch buffer; no dynamically exported helper symbols or per-client state. */
#include "home_common.inc"
#include "home_system.inc"
#include "home_network.inc"
#include "home_storage.inc"
#include "home_clients.inc"
#include "home_cache.inc"
#include "home_rpc.inc"

static const struct ubus_method zte_pon_methods[] = {
	UBUS_METHOD("tick", rpc_zte_pon_tick, rpc_tick_policy),
	UBUS_METHOD_NOARG("snapshot", rpc_zte_pon_snapshot),
	UBUS_METHOD_NOARG("home", rpc_zte_pon_home),
};

static struct ubus_object_type zte_pon_obj_type =
	UBUS_OBJECT_TYPE("zte.pon", zte_pon_methods);

static struct ubus_object zte_pon_obj = {
	.name = "zte.pon",
	.type = &zte_pon_obj_type,
	.methods = zte_pon_methods,
	.n_methods = ARRAY_SIZE(zte_pon_methods),
};

static int rpc_zte_pon_api_init(const struct rpc_daemon_ops *ops,
				struct ubus_context *ctx)
{
	(void)ops;
	return ubus_add_object(ctx, &zte_pon_obj);
}

struct rpc_plugin rpc_plugin = {
	.init = rpc_zte_pon_api_init
};
