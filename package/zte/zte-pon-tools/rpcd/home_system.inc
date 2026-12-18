/* SPDX-License-Identifier: GPL-2.0-only */
static void rpc_read_compatible(char *compat, size_t compat_sz,
				char *model, size_t model_sz)
{
	char raw[128];
	ssize_t n;

	compat[0] = '\0';
	n = rpc_read_file_raw("/proc/device-tree/compatible", raw, sizeof(raw));
	if (n > 0 && raw[0] != '\0') {
		/* First NUL-terminated string in device-tree compatible property */
		size_t len = strlen(raw);

		while (len > 0U && isspace((unsigned char)raw[len - 1U]))
			raw[--len] = '\0';
		rpc_copy_str(compat, compat_sz, raw);
	}
	if (compat[0] == '\0')
		rpc_read_line("/tmp/sysinfo/board_name", compat, compat_sz);

	if (rpc_contains_ci(compat, "g100s-17n3"))
		rpc_copy_str(model, model_sz, "G100S-17N3");
	else if (rpc_contains_ci(compat, "g100p-17n3"))
		rpc_copy_str(model, model_sz, "G100P-17N3");
	else if (rpc_contains_ci(compat, "f7715tv3"))
		rpc_copy_str(model, model_sz, "F7715TV3");
	else
		rpc_copy_str(model, model_sz, compat);
}

static void rpc_read_os_desc(char *out, size_t out_sz)
{
	char buf[1024];
	char *p;

	rpc_copy_str(out, out_sz, "iStoreOS 25.12");
	if (rpc_read_file_raw("/etc/openwrt_release", buf, sizeof(buf)) <= 0)
		return;

	p = buf;
	while (*p != '\0') {
		char *eol = strchr(p, '\n');
		char *line = p;

		if (eol) {
			*eol = '\0';
			p = eol + 1;
		} else {
			p += strlen(p);
		}
		while (*line != '\0' && isspace((unsigned char)*line))
			line++;
		if (strncmp(line, "DISTRIB_DESCRIPTION=", 20) == 0) {
			char *val = line + 20;
			size_t len = strlen(val);

			while (len > 0U && isspace((unsigned char)val[len - 1U]))
				val[--len] = '\0';
			if (len >= 2U &&
			    ((val[0] == '\'' && val[len - 1U] == '\'') ||
			     (val[0] == '"' && val[len - 1U] == '"'))) {
				val[len - 1U] = '\0';
				val++;
			}
			if (val[0] != '\0')
				rpc_copy_str(out, out_sz, val);
			return;
		}
	}
}

static void rpc_read_overlay_kb(uint64_t *free_kb, uint64_t *total_kb)
{
	struct statvfs sv;
	uint64_t bsize;

	*free_kb = 0ULL;
	*total_kb = 0ULL;

	if (statvfs("/overlay", &sv) != 0 || sv.f_blocks == 0) {
		if (statvfs("/", &sv) != 0 || sv.f_blocks == 0)
			return;
	}
	bsize = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
	if (bsize >= 1024ULL && (bsize % 1024ULL) == 0ULL) {
		uint64_t kpb = bsize / 1024ULL;

		*total_kb = (uint64_t)sv.f_blocks * kpb;
		*free_kb = (uint64_t)sv.f_bavail * kpb;
	} else {
		*total_kb = ((uint64_t)sv.f_blocks * bsize) / 1024ULL;
		*free_kb = ((uint64_t)sv.f_bavail * bsize) / 1024ULL;
	}
}

static bool rpc_parse_cpu_line(const char *s, struct rpc_cpu_ticks *t)
{
	unsigned long long u = 0, ni = 0, sy = 0, id = 0;
	unsigned long long io = 0, ir = 0, si = 0, st = 0;
	int n;

	memset(t, 0, sizeof(*t));
	n = sscanf(s, "%llu %llu %llu %llu %llu %llu %llu %llu",
		   &u, &ni, &sy, &id, &io, &ir, &si, &st);
	if (n < 4)
		return false;
	t->user = (uint64_t)u;
	t->nice = (uint64_t)ni;
	t->system = (uint64_t)sy;
	t->idle = (uint64_t)id;
	t->iowait = (uint64_t)io;
	t->irq = (uint64_t)ir;
	t->softirq = (uint64_t)si;
	t->steal = (uint64_t)st;
	t->valid = true;
	return true;
}

static uint32_t rpc_calc_busy_pct(const struct rpc_cpu_ticks *prev,
				  const struct rpc_cpu_ticks *cur)
{
	uint64_t d_usr, d_sys, d_idle, d_irq, d_sirq, d_tot;

	if (!prev->valid || !cur->valid)
		return 0U;
	d_usr = ((cur->user >= prev->user) ? (cur->user - prev->user) : 0ULL) +
		((cur->nice >= prev->nice) ? (cur->nice - prev->nice) : 0ULL);
	d_sys = ((cur->system >= prev->system) ? (cur->system - prev->system) : 0ULL) +
		((cur->steal >= prev->steal) ? (cur->steal - prev->steal) : 0ULL);
	d_idle = ((cur->idle >= prev->idle) ? (cur->idle - prev->idle) : 0ULL) +
		 ((cur->iowait >= prev->iowait) ? (cur->iowait - prev->iowait) : 0ULL);
	d_irq = (cur->irq >= prev->irq) ? (cur->irq - prev->irq) : 0ULL;
	d_sirq = (cur->softirq >= prev->softirq) ? (cur->softirq - prev->softirq) : 0ULL;
	d_tot = d_usr + d_sys + d_idle + d_irq + d_sirq;
	if (d_tot == 0ULL)
		return 0U;
	return rpc_pct_u64(d_tot - d_idle, d_tot);
}

static void rpc_sample_cpu_pct(uint64_t now_ms, struct rpc_cpu_pct *out)
{
	struct rpc_cpu_ticks cur_all, cur_0, cur_1;
	char *p;

	memset(out, 0, sizeof(*out));
	if (g_cpu_prev_all.valid && g_cpu_have_pct &&
	    now_ms >= g_cpu_prev_ms && (now_ms - g_cpu_prev_ms) < 250ULL) {
		*out = g_cpu_last_pct;
		return;
	}

	memset(&cur_all, 0, sizeof(cur_all));
	memset(&cur_0, 0, sizeof(cur_0));
	memset(&cur_1, 0, sizeof(cur_1));

	if (rpc_read_file_raw("/proc/stat", g_home_scratch, sizeof(g_home_scratch)) <= 0) {
		if (g_cpu_have_pct)
			*out = g_cpu_last_pct;
		return;
	}

	p = g_home_scratch;
	while (*p != '\0') {
		char *eol = strchr(p, '\n');
		char *line = p;

		if (eol) {
			*eol = '\0';
			p = eol + 1;
		} else {
			p += strlen(p);
		}
		if (strncmp(line, "cpu ", 4) == 0) {
			rpc_parse_cpu_line(line + 4, &cur_all);
		} else if (strncmp(line, "cpu0 ", 5) == 0) {
			rpc_parse_cpu_line(line + 5, &cur_0);
		} else if (strncmp(line, "cpu1 ", 5) == 0) {
			rpc_parse_cpu_line(line + 5, &cur_1);
		} else if (strncmp(line, "cpu", 3) != 0) {
			break;
		}
	}

	if (!cur_all.valid) {
		if (g_cpu_have_pct)
			*out = g_cpu_last_pct;
		return;
	}

	if (!g_cpu_prev_all.valid) {
		g_cpu_prev_all = cur_all;
		g_cpu_prev_0 = cur_0;
		g_cpu_prev_1 = cur_1;
		g_cpu_prev_ms = now_ms;
		return;
	}

	{
		uint64_t d_usr = ((cur_all.user >= g_cpu_prev_all.user) ?
				  (cur_all.user - g_cpu_prev_all.user) : 0ULL) +
				 ((cur_all.nice >= g_cpu_prev_all.nice) ?
				  (cur_all.nice - g_cpu_prev_all.nice) : 0ULL);
		uint64_t d_sys = ((cur_all.system >= g_cpu_prev_all.system) ?
				  (cur_all.system - g_cpu_prev_all.system) : 0ULL) +
				 ((cur_all.steal >= g_cpu_prev_all.steal) ?
				  (cur_all.steal - g_cpu_prev_all.steal) : 0ULL);
		uint64_t d_idle = ((cur_all.idle >= g_cpu_prev_all.idle) ?
				   (cur_all.idle - g_cpu_prev_all.idle) : 0ULL) +
				  ((cur_all.iowait >= g_cpu_prev_all.iowait) ?
				   (cur_all.iowait - g_cpu_prev_all.iowait) : 0ULL);
		uint64_t d_irq = (cur_all.irq >= g_cpu_prev_all.irq) ?
				 (cur_all.irq - g_cpu_prev_all.irq) : 0ULL;
		uint64_t d_sirq = (cur_all.softirq >= g_cpu_prev_all.softirq) ?
				  (cur_all.softirq - g_cpu_prev_all.softirq) : 0ULL;
		uint64_t d_tot = d_usr + d_sys + d_idle + d_irq + d_sirq;

		if (d_tot > 0ULL) {
			struct rpc_cpu_pct pct;

			pct.total_pct = rpc_pct_u64(d_tot - d_idle, d_tot);
			pct.usr_pct = rpc_pct_u64(d_usr, d_tot);
			pct.sys_pct = rpc_pct_u64(d_sys, d_tot);
			pct.irq_pct = rpc_pct_u64(d_irq, d_tot);
			pct.sirq_pct = rpc_pct_u64(d_sirq, d_tot);
			pct.cpu0_pct = rpc_calc_busy_pct(&g_cpu_prev_0, &cur_0);
			pct.cpu1_pct = rpc_calc_busy_pct(&g_cpu_prev_1, &cur_1);

			g_cpu_last_pct = pct;
			g_cpu_have_pct = true;
			g_cpu_prev_all = cur_all;
			g_cpu_prev_0 = cur_0;
			g_cpu_prev_1 = cur_1;
			g_cpu_prev_ms = now_ms;
		}
	}

	if (g_cpu_have_pct)
		*out = g_cpu_last_pct;
}

static void rpc_read_loadavg(const struct zte_pon_shm *snap, bool has_shm,
			     char load1[16], char load5[16], char load15[16])
{
	char buf[96];

	rpc_copy_str(load1, 16U, (has_shm && snap->sys_load1[0]) ? snap->sys_load1 : "0.00");
	rpc_copy_str(load5, 16U, "0.00");
	rpc_copy_str(load15, 16U, "0.00");

	if (rpc_read_line("/proc/loadavg", buf, sizeof(buf))) {
		char a[16], b[16], c[16];

		if (sscanf(buf, "%15s %15s %15s", a, b, c) == 3) {
			rpc_copy_str(load1, 16U, a);
			rpc_copy_str(load5, 16U, b);
			rpc_copy_str(load15, 16U, c);
		}
	}
}

static void rpc_read_memory(const struct zte_pon_shm *snap, bool has_shm,
			    struct rpc_mem_info *mem)
{
	bool got_avail = false;
	char *p;

	memset(mem, 0, sizeof(*mem));

	if (rpc_read_file_raw("/proc/meminfo", g_home_scratch, sizeof(g_home_scratch)) > 0) {
		p = g_home_scratch;
		while (*p != '\0') {
			char *eol = strchr(p, '\n');
			char *line = p;

			if (eol) {
				*eol = '\0';
				p = eol + 1;
			} else {
				p += strlen(p);
			}
			if (strncmp(line, "MemTotal:", 9) == 0) {
				mem->total_kb = (uint32_t)strtoul(line + 9, NULL, 10);
			} else if (strncmp(line, "MemFree:", 8) == 0) {
				mem->free_kb = (uint32_t)strtoul(line + 8, NULL, 10);
			} else if (strncmp(line, "MemAvailable:", 13) == 0) {
				mem->avail_kb = (uint32_t)strtoul(line + 13, NULL, 10);
				got_avail = true;
			} else if (strncmp(line, "Buffers:", 8) == 0) {
				mem->buffers_kb = (uint32_t)strtoul(line + 8, NULL, 10);
			} else if (strncmp(line, "Cached:", 7) == 0) {
				mem->cached_kb = (uint32_t)strtoul(line + 7, NULL, 10);
			} else if (strncmp(line, "Slab:", 5) == 0) {
				mem->slab_kb = (uint32_t)strtoul(line + 5, NULL, 10);
			}
		}
	}

	if (mem->total_kb == 0U && has_shm) {
		mem->total_kb = snap->sys_mem_total_kb;
		mem->avail_kb = snap->sys_mem_avail_kb;
		mem->used_kb = snap->sys_mem_used_kb;
	} else {
		if (!got_avail) {
			uint64_t est = (uint64_t)mem->free_kb +
				       (uint64_t)mem->buffers_kb +
				       (uint64_t)mem->cached_kb;
			mem->avail_kb = (est > (uint64_t)mem->total_kb) ?
					mem->total_kb : (uint32_t)est;
		}
		mem->used_kb = (mem->total_kb > mem->avail_kb) ?
			       (mem->total_kb - mem->avail_kb) : 0U;
	}
	mem->used_pct = rpc_pct_u64((uint64_t)mem->used_kb, (uint64_t)mem->total_kb);

	if (rpc_read_file_raw("/proc/swaps", g_home_scratch, sizeof(g_home_scratch)) > 0) {
		uint32_t ztot = 0U, zused = 0U;

		p = g_home_scratch;
		while (*p != '\0') {
			char *eol = strchr(p, '\n');
			char *line = p;
			char sdev[48], stype[24];
			unsigned int sz = 0U, su = 0U;

			if (eol) {
				*eol = '\0';
				p = eol + 1;
			} else {
				p += strlen(p);
			}
			if (strstr(line, "zram") != NULL &&
			    sscanf(line, "%47s %23s %u %u", sdev, stype, &sz, &su) == 4) {
				ztot += sz;
				zused += su;
			}
		}
		mem->zram_total_kb = ztot;
		mem->zram_used_kb = zused;
	} else if (has_shm) {
		mem->zram_total_kb = snap->sys_zram_total_kb;
		mem->zram_used_kb = snap->sys_zram_used_kb;
	}
}
