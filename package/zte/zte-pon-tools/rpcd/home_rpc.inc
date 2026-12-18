/* SPDX-License-Identifier: GPL-2.0-only */
static void rpc_emit_ports_fallback(void)
{
	static const char * const names[ZTE_PON_SHM_MAX_PORTS] = {
		"pon", "lan1", "lan2", "lan3", "lan4", "lan5"
	};
	static const char * const caps[ZTE_PON_SHM_MAX_PORTS] = {
		"10G/2.5G", "2.5G", "1G", "1G", "1G", "1G"
	};

	for (size_t i = 0U; i < ZTE_PON_SHM_MAX_PORTS; i++) {
		char path[128], duplex[16];
		struct stat sb;
		bool up;
		int32_t spd;
		uint64_t rxb, txb;
		void *sub;

		snprintf(path, sizeof(path), "/sys/class/net/%s", names[i]);
		if (stat(path, &sb) != 0)
			continue;

		snprintf(path, sizeof(path), "/sys/class/net/%s/carrier", names[i]);
		up = (rpc_read_i32(path, 0) == 1);

		snprintf(path, sizeof(path), "/sys/class/net/%s/speed", names[i]);
		spd = up ? rpc_read_i32(path, 0) : 0;
		if (spd < 0)
			spd = 0;

		snprintf(path, sizeof(path), "/sys/class/net/%s/duplex", names[i]);
		if (!rpc_read_line(path, duplex, sizeof(duplex)))
			rpc_copy_str(duplex, sizeof(duplex), "unknown");

		snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_bytes", names[i]);
		rxb = rpc_read_u64(path, 0ULL);
		snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/tx_bytes", names[i]);
		txb = rpc_read_u64(path, 0ULL);

		sub = blobmsg_open_table(&g_rbuf, NULL);
		blobmsg_add_string(&g_rbuf, "name", names[i]);
		blobmsg_add_string(&g_rbuf, "cap", caps[i]);
		blobmsg_add_u8(&g_rbuf, "up", up ? 1 : 0);
		blobmsg_add_u32(&g_rbuf, "speed", (uint32_t)spd);
		blobmsg_add_string(&g_rbuf, "duplex", duplex);
		blobmsg_add_u64(&g_rbuf, "rx_bps", 0ULL);
		blobmsg_add_u64(&g_rbuf, "tx_bps", 0ULL);
		blobmsg_add_u64(&g_rbuf, "rx_bytes", rxb);
		blobmsg_add_u64(&g_rbuf, "tx_bytes", txb);
		blobmsg_close_table(&g_rbuf, sub);
	}
}

static int rpc_zte_pon_home(struct ubus_context *ctx, struct ubus_object *obj,
			    struct ubus_request_data *req, const char *method,
			    struct blob_attr *msg)
{
	volatile struct zte_pon_shm *shm = rpc_ensure_shm();
	struct zte_pon_shm snap;
	bool has_shm = false;
	uint64_t now_ms = rpc_mono_ms();
	uint64_t t0_ns = 0ULL, t1_ns = 0ULL;
	struct timespec ts0, ts1;
	void *tbl, *sub, *arr;

	(void)obj;
	(void)method;
	(void)msg;

	if (clock_gettime(CLOCK_MONOTONIC, &ts0) == 0)
		t0_ns = (uint64_t)ts0.tv_sec * 1000000000ULL + (uint64_t)ts0.tv_nsec;

	memset(&snap, 0, sizeof(snap));
	snap.sys_temp_cpu_x10 = -1000;
	snap.sys_temp_wifi24_x10 = -1000;
	snap.sys_temp_wifi5_x10 = -1000;
	snap.npu_conntrack_total = UINT32_MAX;
	snap.npu_conntrack_offload = UINT32_MAX;
	snap.loid_auth_status = 0xffU;
	snap.pond_auth_status = -1;

	if (shm && zte_pon_shm_read_snapshot(shm, &snap) &&
	    snap.mono_ms != 0ULL && now_ms - snap.mono_ms <= 60000ULL) {
		has_shm = true;
		/* Keep zte-pond in 2s live sampling mode while Homepage is open */
		if (g_shm_writable)
			__atomic_store_n(&shm->last_viewer_ms, now_ms, __ATOMIC_RELAXED);
	}

	blob_buf_init(&g_rbuf, 0);

	/* 1. Envelope */
	blobmsg_add_u8(&g_rbuf, "ok", 1);
	blobmsg_add_u64(&g_rbuf, "ts_ms", now_ms);

	/* 2. Device identity & storage */
	{
		char compat[128], model[128], os_desc[128], up_buf[64];
		struct utsname uts;
		uint32_t uptime_sec = 0U;
		uint64_t ovl_free_kb = 0ULL, ovl_total_kb = 0ULL;

		rpc_read_compatible(compat, sizeof(compat), model, sizeof(model));
		rpc_read_os_desc(os_desc, sizeof(os_desc));
		memset(&uts, 0, sizeof(uts));
		(void)uname(&uts);

		if (rpc_read_line("/proc/uptime", up_buf, sizeof(up_buf)))
			uptime_sec = (uint32_t)strtoul(up_buf, NULL, 10);
		else if (has_shm)
			uptime_sec = snap.sys_uptime_sec;

		rpc_read_overlay_kb(&ovl_free_kb, &ovl_total_kb);

		tbl = blobmsg_open_table(&g_rbuf, "device");
		blobmsg_add_string(&g_rbuf, "compatible", compat);
		blobmsg_add_string(&g_rbuf, "model", model);
		blobmsg_add_string(&g_rbuf, "os", os_desc);
		blobmsg_add_string(&g_rbuf, "kernel", uts.release);
		blobmsg_add_u32(&g_rbuf, "uptime_sec", uptime_sec);
		blobmsg_add_u64(&g_rbuf, "overlay_free_kb", ovl_free_kb);
		blobmsg_add_u64(&g_rbuf, "overlay_total_kb", ovl_total_kb);
		blobmsg_close_table(&g_rbuf, tbl);
	}

	/* 3. CPU frequency, governor, per-core live utilization & loadavg */
	{
		uint32_t cpu0_khz, cpu1_khz, min_khz, max_khz;
		char gov[32];
		char load1[16], load5[16], load15[16];
		struct rpc_cpu_pct pct;

		cpu0_khz = (uint32_t)rpc_read_u64(
			"/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", 0ULL);
		if (cpu0_khz == 0U)
			cpu0_khz = (uint32_t)rpc_read_u64(
				"/sys/devices/system/cpu/cpufreq/policy0/scaling_cur_freq", 0ULL);
		if (cpu0_khz == 0U && has_shm)
			cpu0_khz = snap.sys_cpu_cur_khz;

		cpu1_khz = (uint32_t)rpc_read_u64(
			"/sys/devices/system/cpu/cpu1/cpufreq/scaling_cur_freq", 0ULL);
		if (cpu1_khz == 0U)
			cpu1_khz = cpu0_khz;

		min_khz = (uint32_t)rpc_read_u64(
			"/sys/devices/system/cpu/cpu0/cpufreq/scaling_min_freq", 0ULL);
		if (min_khz == 0U)
			min_khz = (uint32_t)rpc_read_u64(
				"/sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq", 0ULL);

		max_khz = (uint32_t)rpc_read_u64(
			"/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq", 0ULL);
		if (max_khz == 0U)
			max_khz = (uint32_t)rpc_read_u64(
				"/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq", 0ULL);
		if (max_khz == 0U && has_shm)
			max_khz = snap.sys_cpu_max_khz;

		if (!rpc_read_line("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
				   gov, sizeof(gov)) &&
		    !rpc_read_line("/sys/devices/system/cpu/cpufreq/policy0/scaling_governor",
				   gov, sizeof(gov)))
			rpc_copy_str(gov, sizeof(gov), has_shm ? snap.sys_cpu_gov : "");

		rpc_sample_cpu_pct(now_ms, &pct);
		rpc_read_loadavg(&snap, has_shm, load1, load5, load15);

		tbl = blobmsg_open_table(&g_rbuf, "cpu");
		blobmsg_add_u32(&g_rbuf, "cpu0_khz", cpu0_khz);
		blobmsg_add_u32(&g_rbuf, "cpu1_khz", cpu1_khz);
		blobmsg_add_u32(&g_rbuf, "min_khz", min_khz);
		blobmsg_add_u32(&g_rbuf, "max_khz", max_khz);
		blobmsg_add_string(&g_rbuf, "governor", gov);
		blobmsg_add_u32(&g_rbuf, "cpu0_pct", pct.cpu0_pct);
		blobmsg_add_u32(&g_rbuf, "cpu1_pct", pct.cpu1_pct);
		blobmsg_add_u32(&g_rbuf, "total_pct", pct.total_pct);
		blobmsg_add_u32(&g_rbuf, "sirq_pct", pct.sirq_pct);
		blobmsg_add_u32(&g_rbuf, "irq_pct", pct.irq_pct);
		blobmsg_add_u32(&g_rbuf, "usr_pct", pct.usr_pct);
		blobmsg_add_u32(&g_rbuf, "sys_pct", pct.sys_pct);
		blobmsg_add_string(&g_rbuf, "load1", load1);
		blobmsg_add_string(&g_rbuf, "load5", load5);
		blobmsg_add_string(&g_rbuf, "load15", load15);
		blobmsg_close_table(&g_rbuf, tbl);
	}

	/* 4. Memory & zRAM */
	{
		struct rpc_mem_info mem;

		rpc_read_memory(&snap, has_shm, &mem);

		tbl = blobmsg_open_table(&g_rbuf, "memory");
		blobmsg_add_u32(&g_rbuf, "total_kb", mem.total_kb);
		blobmsg_add_u32(&g_rbuf, "avail_kb", mem.avail_kb);
		blobmsg_add_u32(&g_rbuf, "used_kb", mem.used_kb);
		blobmsg_add_u32(&g_rbuf, "free_kb", mem.free_kb);
		blobmsg_add_u32(&g_rbuf, "buffers_kb", mem.buffers_kb);
		blobmsg_add_u32(&g_rbuf, "cached_kb", mem.cached_kb);
		blobmsg_add_u32(&g_rbuf, "slab_kb", mem.slab_kb);
		blobmsg_add_u32(&g_rbuf, "used_pct", mem.used_pct);
		blobmsg_add_u32(&g_rbuf, "zram_total_kb", mem.zram_total_kb);
		blobmsg_add_u32(&g_rbuf, "zram_used_kb", mem.zram_used_kb);
		rpc_emit_zram();
		blobmsg_close_table(&g_rbuf, tbl);
	}

	/* 5. Thermal sensors (SoC, Wi-Fi 5G/2.4G, Optical DDM) */
	tbl = blobmsg_open_table(&g_rbuf, "thermal");
	if (has_shm && snap.sys_temp_cpu_x10 > -1000) {
		blobmsg_add_double(&g_rbuf, "soc_c", (double)snap.sys_temp_cpu_x10 / 10.0);
	} else {
		int32_t mdeg = rpc_read_i32("/sys/class/thermal/thermal_zone0/temp", -999999);

		if (mdeg > -100000 && mdeg < 200000) {
			int32_t tenths = (mdeg >= 0) ? ((mdeg + 50) / 100) : ((mdeg - 50) / 100);

			blobmsg_add_double(&g_rbuf, "soc_c", (double)tenths / 10.0);
		} else {
			rpc_add_null(&g_rbuf, "soc_c");
		}
	}
	if (has_shm && snap.sys_temp_wifi5_x10 > -1000)
		blobmsg_add_double(&g_rbuf, "wifi5_c", (double)snap.sys_temp_wifi5_x10 / 10.0);
	else
		rpc_add_null(&g_rbuf, "wifi5_c");
	if (has_shm && snap.sys_temp_wifi24_x10 > -1000)
		blobmsg_add_double(&g_rbuf, "wifi24_c", (double)snap.sys_temp_wifi24_x10 / 10.0);
	else
		rpc_add_null(&g_rbuf, "wifi24_c");
	if (has_shm && snap.opt_valid_ddm)
		blobmsg_add_double(&g_rbuf, "optical_c", (double)snap.opt_temp_x100 / 100.0);
	else
		rpc_add_null(&g_rbuf, "optical_c");
	blobmsg_close_table(&g_rbuf, tbl);

	/* 6. PON optical & registration status */
	tbl = blobmsg_open_table(&g_rbuf, "pon");
	blobmsg_add_u8(&g_rbuf, "present", (has_shm && snap.drv_present != 0U) ? 1 : 0);
	blobmsg_add_string(&g_rbuf, "mode", has_shm ? snap.mode_str : "");
	blobmsg_add_string(&g_rbuf, "state", has_shm ? snap.onu_state_str : "");
	blobmsg_add_u32(&g_rbuf, "state_num", has_shm ? (uint32_t)snap.onu_state_num : 0U);
	if (has_shm && snap.opt_valid_ddm) {
		blobmsg_add_double(&g_rbuf, "rx_dbm", (double)snap.opt_rx_dbm_x100 / 100.0);
		blobmsg_add_double(&g_rbuf, "tx_dbm", (double)snap.opt_tx_dbm_x100 / 100.0);
		blobmsg_add_double(&g_rbuf, "bias_ma", (double)snap.opt_bias_ua10 / 100.0);
	} else {
		rpc_add_null(&g_rbuf, "rx_dbm");
		rpc_add_null(&g_rbuf, "tx_dbm");
		rpc_add_null(&g_rbuf, "bias_ma");
	}
	blobmsg_add_string(&g_rbuf, "olt_vendor", has_shm ? snap.olt_vendor_id : "");
	blobmsg_add_string(&g_rbuf, "vendor", has_shm ? snap.fac_vendor_id : "");
	blobmsg_add_string(&g_rbuf, "onu_id", has_shm ? snap.onu_id_str : "");
	blobmsg_add_u32(&g_rbuf, "eqd", has_shm ? snap.eqd : 0U);
	blobmsg_add_u8(&g_rbuf, "service_ready", (has_shm && snap.service_ready != 0U) ? 1 : 0);
	if (has_shm && snap.loid_auth_status != 0xffU)
		blobmsg_add_u32(&g_rbuf, "loid_auth_status", (uint32_t)snap.loid_auth_status);
	else if (has_shm && snap.pond_auth_status >= 0)
		blobmsg_add_u32(&g_rbuf, "loid_auth_status", (uint32_t)snap.pond_auth_status);
	else
		rpc_add_null(&g_rbuf, "loid_auth_status");
	blobmsg_close_table(&g_rbuf, tbl);

	bool has_stats_rtt = false;
	double stats_rtt_ms = 0.0;

	/* 7. NPU hardware offload & ZX279201 2.5G companion */
	{
		const uint16_t links = snap.npu_zx201_flags;
		const struct zte_pon_shm_port *lan1 = &snap.ports[ZTE_ZX201_LAN1_INDEX];
		struct json_object *stats = has_shm ? rpc_load_stats(now_ms) : NULL;

		has_stats_rtt = rpc_read_stats_rtt(stats, &stats_rtt_ms);
		rpc_emit_apps(stats);
		rpc_emit_update_summary();

		tbl = blobmsg_open_table(&g_rbuf, "npu");
		blobmsg_add_u8(&g_rbuf, "offload_enabled", (has_shm && snap.npu_flow_offload != 0U) ? 1 : 0);
		blobmsg_add_u8(&g_rbuf, "hw_offload_enabled", (has_shm && snap.npu_flow_offload_hw != 0U) ? 1 : 0);
		blobmsg_add_u32(&g_rbuf, "fullcone", has_shm ? (uint32_t)snap.npu_fullcone : 0U);
		rpc_emit_conntrack(stats);
		if (stats)
			json_object_put(stats);
		if (has_shm && snap.npu_zcam_used != UINT32_MAX)
			blobmsg_add_u32(&g_rbuf, "zcam_used", snap.npu_zcam_used);
		else
			rpc_add_null(&g_rbuf, "zcam_used");
		{
			char buf[256];
			unsigned long zcam_cap = 0, mc_grp = 0, mc_acl = 0;
			bool has_zcam_cap = false, has_mc = false, mc_en = false, has_mc_grp = false, has_mc_acl = false;
			FILE *fp = fopen("/sys/devices/platform/19000000.ethernet/offload_summary", "r");
			if (fp) {
				if (fgets(buf, sizeof(buf), fp)) {
					char *p = strstr(buf, "zcam_capacity=");
					if (p && sscanf(p + 14, "%lu", &zcam_cap) == 1 && zcam_cap > 0)
						has_zcam_cap = true;
				}
				fclose(fp);
			}
			fp = fopen("/sys/kernel/debug/zx279133-mcast", "r");
			if (fp) {
				while (fgets(buf, sizeof(buf), fp)) {
					char *p;
					unsigned long v = 0;
					if ((p = strstr(buf, "enabled=")) && sscanf(p + 8, "%lu", &v) == 1) {
						has_mc = true;
						mc_en = (v != 0);
					}
					if ((p = strstr(buf, "active_groups=")) && sscanf(p + 14, "%lu", &mc_grp) == 1)
						has_mc_grp = true;
					if ((p = strstr(buf, "active_acls=")) && sscanf(p + 12, "%lu", &mc_acl) == 1)
						has_mc_acl = true;
				}
				fclose(fp);
			}
			if (!has_mc) {
				fp = fopen("/sys/module/npu/parameters/mcast_offload", "r");
				if (fp) {
					if (fgets(buf, sizeof(buf), fp)) {
						if (buf[0] == '1' || buf[0] == 'Y' || buf[0] == 'y') {
							has_mc = true;
							mc_en = true;
						} else if (buf[0] == '0' || buf[0] == 'N' || buf[0] == 'n') {
							has_mc = true;
							mc_en = false;
						}
					}
					fclose(fp);
				}
			}
			if (has_zcam_cap)
				blobmsg_add_u32(&g_rbuf, "zcam_capacity", (uint32_t)zcam_cap);
			if (has_mc)
				blobmsg_add_u8(&g_rbuf, "mcast_offload", mc_en ? 1 : 0);
			if (has_mc_grp)
				blobmsg_add_u32(&g_rbuf, "mcast_active_groups", (uint32_t)mc_grp);
			if (has_mc_acl)
				blobmsg_add_u32(&g_rbuf, "mcast_active_acls", (uint32_t)mc_acl);
		}
		rpc_link_flag("zx279201_ready", has_shm && (links & ZTE_ZX201_READY_VALID),
			      snap.npu_zx201_ready != 0U);
		if (has_shm && (links & ZTE_ZX201_SPI_LINKS) && lan1->speed_mbps > 0)
			blobmsg_add_u32(&g_rbuf, "zx279201_speed_mbps", (uint32_t)lan1->speed_mbps);
		else
			rpc_add_null(&g_rbuf, "zx279201_speed_mbps");
		blobmsg_close_table(&g_rbuf, tbl);
	}

	/* 8. Wi-Fi WOE offload & radio operstate */
	{
		struct rpc_wifi_info wifi;

		rpc_read_wifi(&wifi);

		tbl = blobmsg_open_table(&g_rbuf, "wifi");
		blobmsg_add_u8(&g_rbuf, "woe_enabled", wifi.woe_enabled ? 1 : 0);
		blobmsg_add_string(&g_rbuf, "mode", wifi.mode);
		blobmsg_add_u32(&g_rbuf, "stas", wifi.stas);
		blobmsg_add_u8(&g_rbuf, "ap5_up", wifi.ap5_up ? 1 : 0);
		blobmsg_add_u8(&g_rbuf, "ap24_up", wifi.ap24_up ? 1 : 0);
		blobmsg_close_table(&g_rbuf, tbl);
	}

	/* 9. Active WAN throughput & autorate / viewer-only RTT */
	{
		struct rpc_wan_info wan;
		uint64_t wan_ms = rpc_mono_ms();

		rpc_read_wan(&snap, has_shm, wan_ms ? wan_ms : now_ms, &wan);
		if (!wan.has_rtt && has_stats_rtt) {
			wan.has_rtt = true;
			wan.rtt_ms = stats_rtt_ms;
		}

		tbl = blobmsg_open_table(&g_rbuf, "wan");
		blobmsg_add_string(&g_rbuf, "ifname", wan.ifname);
		blobmsg_add_u8(&g_rbuf, "up", wan.up ? 1 : 0);
		blobmsg_add_u64(&g_rbuf, "rx_bytes", wan.rx_bytes);
		blobmsg_add_u64(&g_rbuf, "tx_bytes", wan.tx_bytes);
		blobmsg_add_u64(&g_rbuf, "rx_bps", wan.rx_bps);
		blobmsg_add_u64(&g_rbuf, "tx_bps", wan.tx_bps);
		if (wan.has_rtt)
			blobmsg_add_double(&g_rbuf, "rtt_ms", wan.rtt_ms);
		else
			rpc_add_null(&g_rbuf, "rtt_ms");
		blobmsg_close_table(&g_rbuf, tbl);
	}

	/* 10. Physical 6-port matrix + USB storage mount */
	arr = blobmsg_open_array(&g_rbuf, "ports");
	if (has_shm) {
		const uint16_t links = snap.npu_zx201_flags;

		for (uint8_t k = 0; k < snap.port_count && k < ZTE_PON_SHM_MAX_PORTS; k++) {
			const struct zte_pon_shm_port *pt = &snap.ports[k];
			bool up_valid;

			if (!pt->present)
				continue;
			up_valid = (k != ZTE_ZX201_LAN1_INDEX) ||
				   !(links & ZTE_ZX201_SPI_LINKS) ||
				   ((links & ZTE_ZX201_PHY_VALID) != 0U);
			sub = blobmsg_open_table(&g_rbuf, NULL);
			blobmsg_add_string(&g_rbuf, "name", pt->name);
			blobmsg_add_string(&g_rbuf, "cap", pt->cap);
			blobmsg_add_u8(&g_rbuf, "up", (up_valid && pt->up != 0U) ? 1 : 0);
			blobmsg_add_u32(&g_rbuf, "speed", pt->speed_mbps > 0 ? (uint32_t)pt->speed_mbps : 0U);
			blobmsg_add_string(&g_rbuf, "duplex", pt->duplex);
			blobmsg_add_u64(&g_rbuf, "rx_bps", pt->rx_bps);
			blobmsg_add_u64(&g_rbuf, "tx_bps", pt->tx_bps);
			blobmsg_add_u64(&g_rbuf, "rx_bytes", pt->rx_bytes);
			blobmsg_add_u64(&g_rbuf, "tx_bytes", pt->tx_bytes);
			blobmsg_close_table(&g_rbuf, sub);
		}
	} else {
		rpc_emit_ports_fallback();
	}
	blobmsg_close_array(&g_rbuf, arr);

	{
		struct rpc_usb_info usb;

		rpc_read_usb_mount(&usb);
		tbl = blobmsg_open_table(&g_rbuf, "usb");
		blobmsg_add_u8(&g_rbuf, "mounted", usb.mounted ? 1 : 0);
		blobmsg_add_string(&g_rbuf, "device", usb.device);
		blobmsg_add_string(&g_rbuf, "mountpoint", usb.mountpoint);
		blobmsg_close_table(&g_rbuf, tbl);
	}

	/* 11. Active LAN clients (ARP + DHCP leases + Wi-Fi STA classification) */
	{
		rpc_read_clients(&g_home_clients);

		tbl = blobmsg_open_table(&g_rbuf, "clients");
		blobmsg_add_u32(&g_rbuf, "total", g_home_clients.total);
		blobmsg_add_u32(&g_rbuf, "wired", g_home_clients.wired);
		blobmsg_add_u32(&g_rbuf, "wireless", g_home_clients.wireless);
		arr = blobmsg_open_array(&g_rbuf, "list");
		for (uint32_t i = 0U; i < g_home_clients.list_count; i++) {
			const struct rpc_client_entry *ce = &g_home_clients.list[i];

			sub = blobmsg_open_table(&g_rbuf, NULL);
			blobmsg_add_string(&g_rbuf, "ip", ce->ip);
			blobmsg_add_string(&g_rbuf, "mac", ce->mac);
			blobmsg_add_string(&g_rbuf, "hostname", ce->hostname);
			blobmsg_add_string(&g_rbuf, "kind", ce->wireless ? "wireless" : "wired");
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
