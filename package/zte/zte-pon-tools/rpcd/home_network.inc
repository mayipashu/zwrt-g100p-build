/* SPDX-License-Identifier: GPL-2.0-only */
static bool rpc_netdev_is_up(const char *ifname)
{
	char path[128];
	char buf[32];

	if (!ifname || ifname[0] == '\0')
		return false;
	if (snprintf(path, sizeof(path), "/sys/class/net/%.32s/operstate", ifname) >= (int)sizeof(path))
		return false;
	if (rpc_read_line(path, buf, sizeof(buf))) {
		if (strcmp(buf, "up") == 0)
			return true;
		if (strcmp(buf, "down") == 0 ||
		    strcmp(buf, "lowerlayerdown") == 0 ||
		    strcmp(buf, "notpresent") == 0)
			return false;
	}
	if (snprintf(path, sizeof(path), "/sys/class/net/%.32s/carrier", ifname) < (int)sizeof(path) &&
	    rpc_read_i32(path, -1) == 1)
		return true;
	if (snprintf(path, sizeof(path), "/sys/class/net/%.32s/flags", ifname) < (int)sizeof(path) &&
	    rpc_read_line(path, buf, sizeof(buf))) {
		unsigned long fl = strtoul(buf, NULL, 0);

		/* IFF_UP (0x1) | IFF_RUNNING (0x40) */
		return (fl & 0x41UL) == 0x41UL;
	}
	return false;
}

static void rpc_read_wifi(struct rpc_wifi_info *wifi)
{
	char state[24];

	memset(wifi, 0, sizeof(*wifi));

	if (rpc_read_file_raw("/sys/kernel/debug/zx279133_wifi",
			      g_home_scratch, sizeof(g_home_scratch)) > 0) {
		char *nl = strchr(g_home_scratch, '\n');
		char *p = g_home_scratch;

		if (nl)
			*nl = '\0';
		while (*p != '\0') {
			char *tok;

			while (*p != '\0' && isspace((unsigned char)*p))
				p++;
			if (*p == '\0')
				break;
			tok = p;
			while (*p != '\0' && !isspace((unsigned char)*p))
				p++;
			if (*p != '\0')
				*p++ = '\0';

			if (strncmp(tok, "woe_enabled=", 12) == 0) {
				wifi->woe_enabled = (tok[12] == '1');
			} else if (strncmp(tok, "mode=", 5) == 0) {
				rpc_copy_str(wifi->mode, sizeof(wifi->mode), tok + 5);
			} else if (strncmp(tok, "stas=", 5) == 0) {
				wifi->stas = (uint32_t)strtoul(tok + 5, NULL, 10);
			}
		}
	}

	if (rpc_read_line("/sys/class/net/phy0.1-ap0/operstate", state, sizeof(state)))
		wifi->ap5_up = (strcmp(state, "up") == 0);
	if (rpc_read_line("/sys/class/net/phy0.0-ap0/operstate", state, sizeof(state)))
		wifi->ap24_up = (strcmp(state, "up") == 0);
}

static bool rpc_read_autorate_rtt(double *out_rtt_ms)
{
	struct stat sb;
	time_t now_wall;
	char buf[512];
	char *p;
	bool seen_running = false;
	bool running = true;
	bool got_rtt = false;
	double rtt = 0.0;

	if (stat("/var/run/sqm-npu-autorate.state", &sb) != 0)
		return false;
	now_wall = time(NULL);
	if (now_wall == (time_t)-1)
		return false;
	if (now_wall > sb.st_mtime + 30 || sb.st_mtime > now_wall + 5)
		return false;
	if (rpc_read_file_raw("/var/run/sqm-npu-autorate.state", buf, sizeof(buf)) <= 0)
		return false;

	p = buf;
	while (*p != '\0') {
		char *tok;
		char *eq;

		while (*p != '\0' && isspace((unsigned char)*p))
			p++;
		if (*p == '\0')
			break;
		tok = p;
		while (*p != '\0' && !isspace((unsigned char)*p))
			p++;
		if (*p != '\0')
			*p++ = '\0';
		eq = strchr(tok, '=');
		if (!eq)
			continue;
		*eq++ = '\0';
		if (strcmp(tok, "running") == 0) {
			seen_running = true;
			running = (atoi(eq) != 0);
		} else if (strcmp(tok, "rtt_ms") == 0) {
			char *endp = NULL;
			double v;

			errno = 0;
			v = strtod(eq, &endp);
			if (errno == 0 && endp != eq && *endp == '\0' &&
			    v > 0.0 && v < 60000.0) {
				rtt = v;
				got_rtt = true;
			}
		}
	}

	if ((seen_running && !running) || !got_rtt)
		return false;
	*out_rtt_ms = (double)((uint64_t)(rtt * 10.0 + 0.5)) / 10.0;
	return true;
}

static uint64_t rpc_bytes_to_bps(uint64_t bytes, uint64_t dt_ms)
{
	if (dt_ms == 0ULL || bytes == 0ULL)
		return 0ULL;
	if (bytes <= UINT64_MAX / 8000ULL)
		return (bytes * 8000ULL + dt_ms / 2ULL) / dt_ms;
	return (bytes / dt_ms) * 8000ULL + ((bytes % dt_ms) * 8000ULL) / dt_ms;
}

static uint64_t rpc_interp_u64(uint64_t v0, uint64_t v1,
			       uint64_t num, uint64_t den)
{
	uint64_t dv;

	if (den == 0ULL || num == 0ULL || v1 <= v0)
		return v0;
	if (num >= den)
		return v1;
	dv = v1 - v0;
	if (dv <= UINT64_MAX / num)
		return v0 + (dv * num + den / 2ULL) / den;
	return v0 + (dv / den) * num + ((dv % den) * num) / den;
}

static uint64_t rpc_median3_u64(uint64_t a, uint64_t b, uint64_t c)
{
	if (a > b) {
		uint64_t t = a;
		a = b;
		b = t;
	}
	if (b > c) {
		uint64_t t = b;
		b = c;
		c = t;
	}
	if (a > b) {
		uint64_t t = a;
		a = b;
		b = t;
	}
	return b;
}

static void rpc_wan_rate_reset(struct rpc_wan_rate_state *st,
			       const char *ifname,
			       uint64_t rx_bytes, uint64_t tx_bytes,
			       uint64_t now_ms,
			       uint64_t seed_rx_bps, uint64_t seed_tx_bps)
{
	memset(st, 0, sizeof(*st));
	rpc_copy_str(st->ifname, sizeof(st->ifname), ifname);
	st->hist[0].ts_ms = now_ms;
	st->hist[0].rx_bytes = rx_bytes;
	st->hist[0].tx_bytes = tx_bytes;
	st->count = 1U;
	st->rx_bps = seed_rx_bps;
	st->tx_bps = seed_tx_bps;
	st->valid = true;
}

/*
 * Sliding-window interpolated integrator with 3-sample median filtering.
 * Using W = 6000 ms (exact LCM of 1s/2s/3s hardware writeback and poll cadences)
 * plus >=1000 ms dedup eliminates staircase aliasing spikes and zero-troughs
 * under both 1 Hz and 3 Hz NPU/DSA batch counters as well as multi-tab jitter.
 */
static void rpc_wan_rate_sample(struct rpc_wan_rate_state *st,
				const char *ifname,
				uint64_t rx_bytes, uint64_t tx_bytes,
				uint64_t now_ms,
				uint64_t seed_rx_bps, uint64_t seed_tx_bps,
				uint64_t *out_rx_bps, uint64_t *out_tx_bps)
{
	const struct rpc_wan_sample *last;
	uint64_t target, w_rx = 0ULL, w_tx = 0ULL;
	bool full_win = false;

	if (!st->valid || st->count == 0U || strcmp(st->ifname, ifname) != 0) {
		rpc_wan_rate_reset(st, ifname, rx_bytes, tx_bytes, now_ms,
				   seed_rx_bps, seed_tx_bps);
		*out_rx_bps = st->rx_bps;
		*out_tx_bps = st->tx_bps;
		return;
	}

	last = &st->hist[st->count - 1U];
	if (now_ms < last->ts_ms ||
	    (now_ms - last->ts_ms) > RPC_WAN_RATE_STALE_MS ||
	    rx_bytes < last->rx_bytes ||
	    tx_bytes < last->tx_bytes) {
		rpc_wan_rate_reset(st, ifname, rx_bytes, tx_bytes, now_ms, 0ULL, 0ULL);
		*out_rx_bps = 0ULL;
		*out_tx_bps = 0ULL;
		return;
	}

	if ((now_ms - last->ts_ms) < RPC_WAN_RATE_MIN_DT_MS) {
		*out_rx_bps = st->rx_bps;
		*out_tx_bps = st->tx_bps;
		return;
	}

	if (st->count >= RPC_WAN_RATE_HIST_CAP) {
		memmove(&st->hist[0], &st->hist[1],
			(RPC_WAN_RATE_HIST_CAP - 1U) * sizeof(st->hist[0]));
		st->count = RPC_WAN_RATE_HIST_CAP - 1U;
	}
	st->hist[st->count].ts_ms = now_ms;
	st->hist[st->count].rx_bytes = rx_bytes;
	st->hist[st->count].tx_bytes = tx_bytes;
	st->count++;

	/* Prune entries older than 20s while retaining a left bracket <= now_ms - W */
	while (st->count > 2U &&
	       (now_ms - st->hist[1].ts_ms) >= RPC_WAN_RATE_WIN_MS &&
	       (now_ms - st->hist[0].ts_ms) > RPC_WAN_RATE_PRUNE_MS) {
		memmove(&st->hist[0], &st->hist[1],
			(st->count - 1U) * sizeof(st->hist[0]));
		st->count--;
	}

	target = (now_ms > RPC_WAN_RATE_WIN_MS) ? (now_ms - RPC_WAN_RATE_WIN_MS) : 0ULL;
	if (st->hist[0].ts_ms >= target) {
		uint64_t dt_ms = now_ms - st->hist[0].ts_ms;
		uint64_t drx = rx_bytes - st->hist[0].rx_bytes;
		uint64_t dtx = tx_bytes - st->hist[0].tx_bytes;

		w_rx = rpc_bytes_to_bps(drx, dt_ms);
		w_tx = rpc_bytes_to_bps(dtx, dt_ms);
	} else {
		full_win = true;
		for (uint32_t j = st->count - 1U; j > 0U; j--) {
			const struct rpc_wan_sample *s0 = &st->hist[j - 1U];
			const struct rpc_wan_sample *s1 = &st->hist[j];

			if (s0->ts_ms <= target) {
				uint64_t span = s1->ts_ms - s0->ts_ms;
				uint64_t off = target - s0->ts_ms;
				uint64_t rx_a = rpc_interp_u64(s0->rx_bytes, s1->rx_bytes, off, span);
				uint64_t tx_a = rpc_interp_u64(s0->tx_bytes, s1->tx_bytes, off, span);
				uint64_t drx = (rx_bytes >= rx_a) ? (rx_bytes - rx_a) : 0ULL;
				uint64_t dtx = (tx_bytes >= tx_a) ? (tx_bytes - tx_a) : 0ULL;

				w_rx = rpc_bytes_to_bps(drx, RPC_WAN_RATE_WIN_MS);
				w_tx = rpc_bytes_to_bps(dtx, RPC_WAN_RATE_WIN_MS);
				break;
			}
		}
	}

	if (st->w_count == 0U || (now_ms - st->w_last_ms) >= RPC_WAN_RATE_MED_STEP_MS) {
		if (st->w_count < 3U) {
			st->w_rx_bps[st->w_count] = w_rx;
			st->w_tx_bps[st->w_count] = w_tx;
			st->w_count++;
		} else {
			st->w_rx_bps[0] = st->w_rx_bps[1];
			st->w_rx_bps[1] = st->w_rx_bps[2];
			st->w_rx_bps[2] = w_rx;
			st->w_tx_bps[0] = st->w_tx_bps[1];
			st->w_tx_bps[1] = st->w_tx_bps[2];
			st->w_tx_bps[2] = w_tx;
		}
		st->w_last_ms = now_ms;
	} else {
		st->w_rx_bps[st->w_count - 1U] = w_rx;
		st->w_tx_bps[st->w_count - 1U] = w_tx;
	}

	if (full_win && w_rx == 0ULL) {
		st->rx_bps = 0ULL;
	} else if (st->w_count == 1U) {
		st->rx_bps = st->w_rx_bps[0];
	} else if (st->w_count == 2U) {
		st->rx_bps = st->w_rx_bps[0] / 2ULL + st->w_rx_bps[1] / 2ULL;
	} else {
		st->rx_bps = rpc_median3_u64(st->w_rx_bps[0], st->w_rx_bps[1], st->w_rx_bps[2]);
	}

	if (full_win && w_tx == 0ULL) {
		st->tx_bps = 0ULL;
	} else if (st->w_count == 1U) {
		st->tx_bps = st->w_tx_bps[0];
	} else if (st->w_count == 2U) {
		st->tx_bps = st->w_tx_bps[0] / 2ULL + st->w_tx_bps[1] / 2ULL;
	} else {
		st->tx_bps = rpc_median3_u64(st->w_tx_bps[0], st->w_tx_bps[1], st->w_tx_bps[2]);
	}

	*out_rx_bps = st->rx_bps;
	*out_tx_bps = st->tx_bps;
}

static void rpc_read_wan(const struct zte_pon_shm *snap, bool has_shm,
			 uint64_t now_ms, struct rpc_wan_info *wan)
{
	int best_rank = -1;
	char *p;

	memset(wan, 0, sizeof(*wan));

	if (rpc_read_file_raw("/proc/net/dev", g_home_scratch, sizeof(g_home_scratch)) > 0) {
		p = g_home_scratch;
		while (*p != '\0') {
			char *eol = strchr(p, '\n');
			char *line = p;
			char *colon;
			char *name;
			size_t nlen;
			int rank = -1;
			bool up = false;
			unsigned long long rx_b = 0ULL, tx_b = 0ULL;

			if (eol) {
				*eol = '\0';
				p = eol + 1;
			} else {
				p += strlen(p);
			}
			colon = strchr(line, ':');
			if (!colon)
				continue;
			*colon = '\0';
			name = line;
			while (*name != '\0' && isspace((unsigned char)*name))
				name++;
			nlen = strlen(name);
			while (nlen > 0U && isspace((unsigned char)name[nlen - 1U]))
				name[--nlen] = '\0';
			if (nlen == 0U)
				continue;

			if (strcmp(name, "pppoe-wan") == 0) {
				up = rpc_netdev_is_up(name);
				rank = up ? 7 : 3;
			} else if (strncmp(name, "pon.", 4) == 0 && name[4] != '\0') {
				up = rpc_netdev_is_up(name);
				rank = up ? 6 : 2;
			} else if (strcmp(name, "pon") == 0) {
				up = rpc_netdev_is_up(name);
				rank = up ? 5 : 1;
			} else if (strcmp(name, "eth0") == 0) {
				up = rpc_netdev_is_up(name);
				rank = up ? 4 : 0;
			} else {
				continue;
			}

			if (rank <= best_rank)
				continue;
			if (sscanf(colon + 1,
				   "%llu %*u %*u %*u %*u %*u %*u %*u %llu",
				   &rx_b, &tx_b) != 2)
				continue;

			best_rank = rank;
			rpc_copy_str(wan->ifname, sizeof(wan->ifname), name);
			wan->up = up;
			wan->rx_bytes = (uint64_t)rx_b;
			wan->tx_bytes = (uint64_t)tx_b;
			if (best_rank == 7)
				break;
		}
	}

	if (wan->ifname[0] != '\0') {
		uint64_t seed_rx = 0ULL, seed_tx = 0ULL;

		if (has_shm && snap->ports[0].present &&
		    strcmp(wan->ifname, snap->ports[0].name) == 0) {
			seed_rx = snap->ports[0].rx_bps;
			seed_tx = snap->ports[0].tx_bps;
		}
		rpc_wan_rate_sample(&g_wan_prev, wan->ifname,
				    wan->rx_bytes, wan->tx_bytes, now_ms,
				    seed_rx, seed_tx,
				    &wan->rx_bps, &wan->tx_bps);
	}

	wan->has_rtt = rpc_read_autorate_rtt(&wan->rtt_ms);
}
