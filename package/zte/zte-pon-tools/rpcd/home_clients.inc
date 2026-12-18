/* SPDX-License-Identifier: GPL-2.0-only */
static bool rpc_parse_mac(const char *s, uint8_t mac[6])
{
	unsigned int b[6];
	int consumed = 0;

	if (!s)
		return false;
	if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x%n",
		   &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &consumed) != 6)
		return false;
	if (consumed != 17)
		return false;
	if (s[consumed] != '\0' && !isspace((unsigned char)s[consumed]))
		return false;
	if (s[2] != ':' || s[5] != ':' || s[8] != ':' || s[11] != ':' || s[14] != ':')
		return false;
	for (int i = 0; i < 6; i++) {
		if (!isxdigit((unsigned char)s[i * 3]) ||
		    !isxdigit((unsigned char)s[i * 3 + 1]))
			return false;
		mac[i] = (uint8_t)b[i];
	}
	return true;
}

static void rpc_format_mac(const uint8_t mac[6], char out[18])
{
	static const char hex[] = "0123456789abcdef";

	for (int i = 0; i < 6; i++) {
		out[i * 3] = hex[(mac[i] >> 4) & 0x0fU];
		out[i * 3 + 1] = hex[mac[i] & 0x0fU];
		if (i < 5)
			out[i * 3 + 2] = ':';
	}
	out[17] = '\0';
}

static bool rpc_mac_is_valid(const uint8_t mac[6])
{
	bool all_zero = true;
	bool all_ff = true;

	for (int i = 0; i < 6; i++) {
		if (mac[i] != 0x00U)
			all_zero = false;
		if (mac[i] != 0xffU)
			all_ff = false;
	}
	return !all_zero && !all_ff;
}

static bool rpc_mac_set_has(const uint8_t set[][6], size_t cnt, const uint8_t mac[6])
{
	for (size_t i = 0U; i < cnt; i++) {
		if (memcmp(set[i], mac, 6U) == 0)
			return true;
	}
	return false;
}

static void rpc_mac_set_add(uint8_t set[][6], size_t *cnt, size_t cap, const uint8_t mac[6])
{
	if (!rpc_mac_is_valid(mac) || *cnt >= cap)
		return;
	if (rpc_mac_set_has(set, *cnt, mac))
		return;
	memcpy(set[*cnt], mac, 6U);
	(*cnt)++;
}

static bool rpc_is_wireless_ifname(const char *ifname)
{
	char path[192];
	struct stat sb;

	if (!ifname || ifname[0] == '\0')
		return false;
	if (snprintf(path, sizeof(path), "/sys/class/net/%.63s/phy80211", ifname) < (int)sizeof(path) &&
	    stat(path, &sb) == 0)
		return true;
	if (snprintf(path, sizeof(path), "/sys/class/net/%.63s/wireless", ifname) < (int)sizeof(path) &&
	    stat(path, &sb) == 0)
		return true;
	return strncmp(ifname, "phy", 3) == 0 ||
	       strncmp(ifname, "wlan", 4) == 0 ||
	       strncmp(ifname, "wl", 2) == 0 ||
	       strncmp(ifname, "rax", 3) == 0 ||
	       strncmp(ifname, "ra", 2) == 0 ||
	       strncmp(ifname, "ath", 3) == 0;
}

static void rpc_collect_wifi_macs_brfdb(uint8_t wifi_macs[][6], size_t *cnt, size_t cap)
{
	uint16_t wifi_ports[RPC_HOME_MAX_BR_PORTS];
	size_t wifi_port_cnt = 0U;
	DIR *dir;
	struct dirent *ent;
	int fd;

	dir = opendir("/sys/class/net/br-lan/brif");
	if (!dir)
		return;

	while ((ent = readdir(dir)) != NULL && wifi_port_cnt < RPC_HOME_MAX_BR_PORTS) {
		char path[192];
		char buf[32];

		if (ent->d_name[0] == '.')
			continue;
		if (!rpc_is_wireless_ifname(ent->d_name))
			continue;
		if (snprintf(path, sizeof(path), "/sys/class/net/br-lan/brif/%.63s/port_no",
			     ent->d_name) >= (int)sizeof(path))
			continue;
		if (rpc_read_line(path, buf, sizeof(buf))) {
			unsigned long pno = strtoul(buf, NULL, 0);

			if (pno > 0UL && pno <= 0xffffUL)
				wifi_ports[wifi_port_cnt++] = (uint16_t)pno;
		}
	}
	closedir(dir);

	if (wifi_port_cnt == 0U)
		return;

	fd = open("/sys/class/net/br-lan/brforward", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return;

	for (int chunks = 0; chunks < 8 && *cnt < cap; chunks++) {
		struct rpc_br_fdb_entry recs[64];
		ssize_t n = read(fd, recs, sizeof(recs));
		size_t count;

		if (n <= 0)
			break;
		count = (size_t)n / sizeof(struct rpc_br_fdb_entry);
		for (size_t i = 0U; i < count; i++) {
			uint16_t pno;

			if (recs[i].is_local)
				continue;
			pno = (uint16_t)(((uint16_t)recs[i].port_hi << 8) |
					 (uint16_t)recs[i].port_no);
			for (size_t j = 0U; j < wifi_port_cnt; j++) {
				if (wifi_ports[j] == pno) {
					rpc_mac_set_add(wifi_macs, cnt, cap, recs[i].mac_addr);
					break;
				}
			}
		}
		if (count < 64U)
			break;
	}
	close(fd);
}

static void rpc_collect_wifi_macs_debugfs(uint8_t wifi_macs[][6], size_t *cnt, size_t cap)
{
	DIR *root;
	struct dirent *phy_ent;
	int phy_scanned = 0;

	root = opendir("/sys/kernel/debug/ieee80211");
	if (!root)
		return;

	while ((phy_ent = readdir(root)) != NULL && phy_scanned < 8 && *cnt < cap) {
		char path[256];
		DIR *phy_dir;

		if (strncmp(phy_ent->d_name, "phy", 3) != 0)
			continue;
		phy_scanned++;

		/* MT7996 WOE per-STA offload table catches HW-offloaded STAs even if brfdb aged */
		if (snprintf(path, sizeof(path), "/sys/kernel/debug/ieee80211/%.32s/mt76/woe_tx",
			     phy_ent->d_name) < (int)sizeof(path) &&
		    rpc_read_file_raw(path, g_home_scratch, sizeof(g_home_scratch)) > 0) {
			char *p = g_home_scratch;

			while (*p != '\0' && *cnt < cap) {
				char *eol = strchr(p, '\n');
				char *line = p;
				uint8_t mac[6];

				if (eol) {
					*eol = '\0';
					p = eol + 1;
				} else {
					p += strlen(p);
				}
				while (*line != '\0' && isspace((unsigned char)*line))
					line++;
				if (rpc_parse_mac(line, mac))
					rpc_mac_set_add(wifi_macs, cnt, cap, mac);
			}
		}

		/* Standard mac80211 associated stations directories */
		if (snprintf(path, sizeof(path), "/sys/kernel/debug/ieee80211/%.32s",
			     phy_ent->d_name) >= (int)sizeof(path))
			continue;
		phy_dir = opendir(path);
		if (!phy_dir)
			continue;

		{
			struct dirent *nd_ent;

			while ((nd_ent = readdir(phy_dir)) != NULL && *cnt < cap) {
				char sta_path[320];
				DIR *sta_dir;
				struct dirent *sta_ent;

				if (strncmp(nd_ent->d_name, "netdev:", 7) != 0)
					continue;
				if (snprintf(sta_path, sizeof(sta_path),
					     "/sys/kernel/debug/ieee80211/%.32s/%.64s/stations",
					     phy_ent->d_name, nd_ent->d_name) >= (int)sizeof(sta_path))
					continue;
				sta_dir = opendir(sta_path);
				if (!sta_dir)
					continue;
				while ((sta_ent = readdir(sta_dir)) != NULL && *cnt < cap) {
					uint8_t mac[6];

					if (sta_ent->d_name[0] == '.')
						continue;
					if (rpc_parse_mac(sta_ent->d_name, mac))
						rpc_mac_set_add(wifi_macs, cnt, cap, mac);
				}
				closedir(sta_dir);
			}
		}
		closedir(phy_dir);
	}
	closedir(root);
}

static size_t rpc_read_dhcp_leases(struct rpc_dhcp_lease *leases, size_t max_leases)
{
	size_t cnt = 0U;
	char *p;

	if (rpc_read_file_raw("/tmp/dhcp.leases", g_home_scratch, sizeof(g_home_scratch)) <= 0)
		return 0U;

	p = g_home_scratch;
	while (*p != '\0') {
		char *eol = strchr(p, '\n');
		char *line = p;
		unsigned long long exp = 0ULL;
		char mac_s[24], ip_s[24], host_s[64];
		uint8_t mac[6];
		bool updated = false;

		if (eol) {
			*eol = '\0';
			p = eol + 1;
		} else {
			p += strlen(p);
		}
		if (sscanf(line, "%llu %23s %23s %63s", &exp, mac_s, ip_s, host_s) < 4)
			continue;
		if (!rpc_parse_mac(mac_s, mac) || !rpc_mac_is_valid(mac))
			continue;
		if (strcmp(host_s, "*") == 0 || strcmp(host_s, "-") == 0)
			host_s[0] = '\0';

		for (size_t i = 0U; i < cnt; i++) {
			if (memcmp(leases[i].mac, mac, 6U) == 0) {
				rpc_copy_str(leases[i].ip, sizeof(leases[i].ip), ip_s);
				if (host_s[0] != '\0')
					rpc_copy_str(leases[i].hostname, sizeof(leases[i].hostname), host_s);
				updated = true;
				break;
			}
		}
		if (!updated && cnt < max_leases) {
			memcpy(leases[cnt].mac, mac, 6U);
			rpc_copy_str(leases[cnt].ip, sizeof(leases[cnt].ip), ip_s);
			rpc_copy_str(leases[cnt].hostname, sizeof(leases[cnt].hostname), host_s);
			cnt++;
		}
	}
	return cnt;
}

static const char *rpc_find_lease_hostname(const struct rpc_dhcp_lease *leases,
					   size_t lease_cnt,
					   const uint8_t mac[6],
					   const char *ip)
{
	const char *fallback = "";

	for (size_t i = 0U; i < lease_cnt; i++) {
		if (memcmp(leases[i].mac, mac, 6U) != 0)
			continue;
		if (leases[i].hostname[0] == '\0')
			continue;
		if (ip && strcmp(leases[i].ip, ip) == 0)
			return leases[i].hostname;
		fallback = leases[i].hostname;
	}
	return fallback;
}

static void rpc_read_clients(struct rpc_clients_info *out)
{
	uint8_t wifi_macs[RPC_HOME_MAX_WIFI_MACS][6];
	size_t wifi_mac_cnt = 0U;
	uint8_t seen_macs[RPC_HOME_MAX_SEEN_MACS][6];
	size_t seen_cnt = 0U;
	size_t lease_cnt;
	char *p;
	bool first_line = true;

	memset(out, 0, sizeof(*out));

	rpc_collect_wifi_macs_brfdb(wifi_macs, &wifi_mac_cnt, RPC_HOME_MAX_WIFI_MACS);
	rpc_collect_wifi_macs_debugfs(wifi_macs, &wifi_mac_cnt, RPC_HOME_MAX_WIFI_MACS);
	lease_cnt = rpc_read_dhcp_leases(g_home_leases, RPC_HOME_MAX_LEASES);

	if (rpc_read_file_raw("/proc/net/arp", g_home_scratch, sizeof(g_home_scratch)) <= 0)
		return;

	p = g_home_scratch;
	while (*p != '\0') {
		char *eol = strchr(p, '\n');
		char *line = p;
		char ip_s[24], hw_s[16], flags_s[16], mac_s[24], mask_s[16], dev_s[32];
		uint8_t mac[6];
		unsigned long flags;
		bool is_wifi;

		if (eol) {
			*eol = '\0';
			p = eol + 1;
		} else {
			p += strlen(p);
		}
		if (first_line) {
			first_line = false;
			continue;
		}
		if (sscanf(line, "%23s %15s %15s %23s %15s %31s",
			   ip_s, hw_s, flags_s, mac_s, mask_s, dev_s) != 6)
			continue;
		if (strcmp(dev_s, "br-lan") != 0)
			continue;
		flags = strtoul(flags_s, NULL, 0);
		if (flags == 0UL)
			continue;
		if (!rpc_parse_mac(mac_s, mac) || !rpc_mac_is_valid(mac))
			continue;
		if (rpc_mac_set_has(seen_macs, seen_cnt, mac))
			continue;
		rpc_mac_set_add(seen_macs, &seen_cnt, RPC_HOME_MAX_SEEN_MACS, mac);

		is_wifi = rpc_mac_set_has(wifi_macs, wifi_mac_cnt, mac);
		out->total++;
		if (is_wifi)
			out->wireless++;
		else
			out->wired++;

		if (out->list_count < RPC_HOME_MAX_CLIENTS) {
			struct rpc_client_entry *ce = &out->list[out->list_count++];
			const char *hn = rpc_find_lease_hostname(g_home_leases, lease_cnt, mac, ip_s);

			rpc_copy_str(ce->ip, sizeof(ce->ip), ip_s);
			rpc_format_mac(mac, ce->mac);
			rpc_copy_str(ce->hostname, sizeof(ce->hostname), hn);
			ce->wireless = is_wifi;
		}
	}
}
