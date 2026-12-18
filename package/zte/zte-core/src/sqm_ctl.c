// SPDX-License-Identifier: GPL-2.0-only
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "zte_core.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define AUTORATE_STATE_PATH	"/var/run/sqm-npu-autorate.state"
#define AUTORATE_ARGS_PATH	"/var/run/sqm-npu-autorate.args"
#define MAC_GUARD_FLAG_PATH	"/var/run/sqm-npu-mac-guard.enable"
#define MAC_GUARD_STATE_PATH	"/var/run/sqm-npu-mac-pol.state"
#define CONN_PREV_PATH		"/tmp/sqm-npu-conn.prev"
#define DNSMASQ_SET_PATH	"/tmp/dnsmasq.d/sqm-npu-sets.conf"
#define DHCP_LEASES_PATH	"/tmp/dhcp.leases"
#define SQM_UCI_PATH		"/etc/config/sqm-npu"

extern void zc_collect_wan_phys_ports(struct zte_npu_wan_ports_req *req_out);

static const uint32_t g_default_weights[8] = {
	245760, 65536, 65536, 16384, 16384, 16384, 4096, 1536
};

static const char * const g_counter_keys[16] = {
	"dpi_bt_handshake",
	"dpi_bt_dht",
	"dpi_bt_tracker",
	"dpi_utp",
	"dpi_stun",
	"dpi_web",
	"dpi_sni",
	"dpi_sig",
	"fanout_triggers",
	"demotions_elephant",
	"demotions_retroactive",
	"demotions_bulk",
	"demotions_pps",
	"demotions_ack",
	"whitelist_hits",
	"hw_port_hints",
};

static const char *learn_reason_str(uint8_t r)
{
	switch (r) {
	case 1: return "bt_handshake";
	case 2: return "bt_dht";
	case 3: return "bt_tracker";
	case 4: return "utp";
	case 5: return "fanout";
	case 6: return "elephant";
	case 7: return "sni_sig";
	default: return "none";
	}
}

static bool parse_mac_str(const char *s, uint8_t mac[6])
{
	uint8_t out[6];

	if (!s)
		return false;
	while (*s && isspace((unsigned char)*s))
		s++;
	for (int i = 0; i < 6; i++) {
		if (!isxdigit((unsigned char)s[0]) || !isxdigit((unsigned char)s[1]))
			return false;
		char hex[3] = { s[0], s[1], '\0' };
		out[i] = (uint8_t)strtoul(hex, NULL, 16);
		s += 2;
		if (i < 5) {
			if (*s != ':')
				return false;
			s++;
		}
	}
	while (*s && isspace((unsigned char)*s))
		s++;
	if (*s != '\0' || (out[0] & 0x01U) != 0U)
		return false;
	if ((out[0] | out[1] | out[2] | out[3] | out[4] | out[5]) == 0U)
		return false;
	memcpy(mac, out, 6);
	return true;
}

static void format_mac_str(const uint8_t mac[6], char out[20])
{
	snprintf(out, 20, "%02x:%02x:%02x:%02x:%02x:%02x",
		 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void format_family_addr(uint8_t family, const uint8_t addr[16],
			       char *out, size_t out_sz)
{
	out[0] = '\0';
	if (family == AF_INET || family == 2U)
		(void)inet_ntop(AF_INET, addr, out, (socklen_t)out_sz);
	else if (family == AF_INET6 || family == 10U)
		(void)inet_ntop(AF_INET6, addr, out, (socklen_t)out_sz);
	if (!out[0])
		snprintf(out, out_sz, "0.0.0.0");
}

static int local_tz_offset_minutes(struct tm *lt_out)
{
	time_t now = time(NULL);
	struct tm lt, gt;

	if (!localtime_r(&now, &lt) || !gmtime_r(&now, &gt))
		return 480; /* Default UTC+8 if clock unavailable */
	if (lt_out)
		*lt_out = lt;

	int day_diff = lt.tm_yday - gt.tm_yday;
	if (day_diff > 1)
		day_diff = -1;
	else if (day_diff < -1)
		day_diff = 1;
	int mins = day_diff * 1440 + (lt.tm_hour - gt.tm_hour) * 60 +
		   (lt.tm_min - gt.tm_min);
	if (mins < -840)
		mins = -840;
	if (mins > 840)
		mins = 840;
	return mins;
}

static bool parse_hhmm_minutes(const char *s, uint16_t *min_out, uint16_t defval)
{
	unsigned int hh = 0, mm = 0;

	if (!s || !*s) {
		*min_out = defval;
		return true;
	}
	if (sscanf(s, "%u:%u", &hh, &mm) != 2)
		return false;
	if (hh == 24U && mm == 0U) {
		*min_out = 1440U;
		return true;
	}
	if (hh > 23U || mm > 59U)
		return false;
	*min_out = (uint16_t)(hh * 60U + mm);
	return true;
}

/*
 * Parse weekday spec into bitmask matching tm_wday & kernel days_mask:
 *   bit 0 = Sun (0 or 7), bit 1 = Mon (1) ... bit 6 = Sat (6).
 */
static uint8_t parse_weekdays_mask(const char *s)
{
	if (!s || !*s || !strcasecmp(s, "all") || !strcasecmp(s, "daily") ||
	    !strcmp(s, "*"))
		return 0x7fU;
	if (!strcasecmp(s, "weekdays") || !strcasecmp(s, "workdays"))
		return 0x3eU; /* Mon..Fri */
	if (!strcasecmp(s, "weekend") || !strcasecmp(s, "weekends"))
		return 0x41U; /* Sun,Sat */

	char buf[128], *save = NULL;
	uint8_t mask = 0;
	snprintf(buf, sizeof(buf), "%s", s);
	for (char *tok = strtok_r(buf, " ,;\t", &save); tok;
	     tok = strtok_r(NULL, " ,;\t", &save)) {
		if (!strcasecmp(tok, "sun") || !strcmp(tok, "0") || !strcmp(tok, "7"))
			mask |= (1U << 0);
		else if (!strcasecmp(tok, "mon") || !strcmp(tok, "1"))
			mask |= (1U << 1);
		else if (!strcasecmp(tok, "tue") || !strcmp(tok, "2"))
			mask |= (1U << 2);
		else if (!strcasecmp(tok, "wed") || !strcmp(tok, "3"))
			mask |= (1U << 3);
		else if (!strcasecmp(tok, "thu") || !strcmp(tok, "4"))
			mask |= (1U << 4);
		else if (!strcasecmp(tok, "fri") || !strcmp(tok, "5"))
			mask |= (1U << 5);
		else if (!strcasecmp(tok, "sat") || !strcmp(tok, "6"))
			mask |= (1U << 6);
		else if (strncmp(tok, "0x", 2) == 0)
			mask |= (uint8_t)(strtoul(tok, NULL, 16) & 0x7fU);
	}
	return mask ? mask : 0x7fU;
}

static bool time_window_is_active(uint8_t days_mask, uint16_t start_min,
				  uint16_t end_min, int wday, int cur_min)
{
	if (wday < 0 || wday > 6 || days_mask == 0)
		return false;
	if (start_min == end_min)
		return (days_mask & (1U << wday)) != 0U;
	if (start_min < end_min) {
		if (!(days_mask & (1U << wday)))
			return false;
		return cur_min >= (int)start_min && cur_min < (int)end_min;
	}
	/* Cross-midnight window (e.g. 23:00 -> 07:00) */
	if (cur_min >= (int)start_min && (days_mask & (1U << wday)))
		return true;
	int prev_wday = (wday + 6) % 7;
	if (cur_min < (int)end_min && (days_mask & (1U << prev_wday)))
		return true;
	return false;
}

static bool zc_valid_token_no_ctrl(const char *s, size_t max_len)
{
	size_t len;

	if (!s || !*s)
		return false;
	len = strlen(s);
	if (len == 0U || len > max_len)
		return false;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c <= 0x20U || c >= 0x7fU)
			return false;
		if (c == ';' || c == '\'' || c == '"' || c == '\\' ||
		    c == '`' || c == '$' || c == '{' || c == '}')
			return false;
	}
	return true;
}

static bool zc_parse_u32_strict(const char *s, uint32_t min_v, uint32_t max_v,
				uint32_t *out)
{
	if (!s || !*s)
		return false;
	uint64_t acc = 0ULL;
	for (const char *p = s; *p; p++) {
		if (*p < '0' || *p > '9')
			return false;
		acc = acc * 10ULL + (uint64_t)(*p - '0');
		if (acc > (uint64_t)max_v)
			return false;
	}
	if (acc < (uint64_t)min_v)
		return false;
	if (out)
		*out = (uint32_t)acc;
	return true;
}

static bool zc_valid_ifname(const char *s)
{
	size_t len;

	if (!zc_valid_token_no_ctrl(s, 15U))
		return false;
	if (!strcmp(s, ".") || !strcmp(s, ".."))
		return false;
	len = strlen(s);
	if (!isalnum((unsigned char)s[0]))
		return false;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(isalnum(c) || c == '_' || c == '-' || c == '.'))
			return false;
	}
	return true;
}

static bool zc_valid_ip_or_cidr_ex(const char *s, bool allow_cidr,
				   bool host_only_cidr, int *af_out)
{
	char addr_buf[64];
	const char *slash;
	uint32_t plen = 0U;
	bool has_cidr = false;
	unsigned char bin[16];

	if (!zc_valid_token_no_ctrl(s, 64U))
		return false;

	slash = strchr(s, '/');
	if (slash) {
		if (!allow_cidr)
			return false;
		if (strchr(slash + 1, '/') != NULL)
			return false;
		size_t alen = (size_t)(slash - s);
		if (alen == 0U || alen >= sizeof(addr_buf))
			return false;
		memcpy(addr_buf, s, alen);
		addr_buf[alen] = '\0';
		if (!zc_parse_u32_strict(slash + 1, 0U, 128U, &plen))
			return false;
		has_cidr = true;
	} else {
		if (strlen(s) >= sizeof(addr_buf))
			return false;
		snprintf(addr_buf, sizeof(addr_buf), "%s", s);
	}

	if (strchr(addr_buf, ':') != NULL) {
		if (inet_pton(AF_INET6, addr_buf, bin) != 1)
			return false;
		if (has_cidr && (host_only_cidr ? (plen != 128U) : (plen > 128U)))
			return false;
		if (af_out)
			*af_out = AF_INET6;
		return true;
	}
	if (inet_pton(AF_INET, addr_buf, bin) != 1)
		return false;
	if (has_cidr && (host_only_cidr ? (plen != 32U) : (plen > 32U)))
		return false;
	if (af_out)
		*af_out = AF_INET;
	return true;
}

static bool zc_valid_ip_or_cidr(const char *s, bool allow_cidr)
{
	return zc_valid_ip_or_cidr_ex(s, allow_cidr, false, NULL);
}

static bool zc_format_port_spec(const char *expr, char *norm_out,
				size_t norm_sz, bool *neg_out,
				bool *multi_out)
{
	if (!expr)
		return false;
	while (*expr == ' ' || *expr == '\t')
		expr++;
	if (!*expr)
		return false;

	bool neg = false;
	if (strncmp(expr, "!=", 2) == 0) {
		neg = true;
		expr += 2;
		while (*expr == ' ' || *expr == '\t')
			expr++;
	}
	if (!*expr || strlen(expr) > 128U)
		return false;
	for (const char *p = expr; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!((c >= '0' && c <= '9') || c == '-' || c == ',' ||
		      c == ' ' || c == '\t'))
			return false;
	}

	char work[136];
	int wn = snprintf(work, sizeof(work), "%s", expr);
	if (wn <= 0 || (size_t)wn >= sizeof(work))
		return false;

	size_t items = 0U, out_len = 0U;
	char *cur = work;
	for (;;) {
		char *comma = strchr(cur, ',');
		if (comma)
			*comma = '\0';
		while (*cur == ' ' || *cur == '\t')
			cur++;
		size_t tl = strlen(cur);
		while (tl > 0U && (cur[tl - 1U] == ' ' || cur[tl - 1U] == '\t'))
			cur[--tl] = '\0';
		if (tl == 0U || items >= 16U)
			return false;

		char *dash = strchr(cur, '-');
		char seg[20];
		int sn;
		if (dash) {
			*dash = '\0';
			if (strchr(dash + 1, '-') != NULL)
				return false;
			uint32_t lo = 0U, hi = 0U;
			if (!zc_parse_u32_strict(cur, 1U, 65535U, &lo) ||
			    !zc_parse_u32_strict(dash + 1, 1U, 65535U, &hi) ||
			    lo > hi)
				return false;
			sn = (lo == hi) ?
			     snprintf(seg, sizeof(seg), "%u", lo) :
			     snprintf(seg, sizeof(seg), "%u-%u", lo, hi);
		} else {
			uint32_t pt = 0U;
			if (!zc_parse_u32_strict(cur, 1U, 65535U, &pt))
				return false;
			sn = snprintf(seg, sizeof(seg), "%u", pt);
		}
		if (sn <= 0 || (size_t)sn >= sizeof(seg))
			return false;
		if (norm_out && norm_sz > 0U) {
			size_t need = (items > 0U ? 2U : 0U) + (size_t)sn;
			if (out_len + need + 1U > norm_sz)
				return false;
			if (items > 0U) {
				norm_out[out_len++] = ',';
				norm_out[out_len++] = ' ';
			}
			memcpy(norm_out + out_len, seg, (size_t)sn);
			out_len += (size_t)sn;
			norm_out[out_len] = '\0';
		}
		items++;
		if (!comma)
			break;
		cur = comma + 1;
	}
	if (neg_out)
		*neg_out = neg;
	if (multi_out)
		*multi_out = (items > 1U);
	return items > 0U;
}

static bool zc_valid_port_spec(const char *s)
{
	return zc_format_port_spec(s, NULL, 0U, NULL, NULL);
}

static bool zc_format_dscp(const char *s, char *out, size_t out_sz)
{
	static const char * const k_dscp_names[] = {
		"cs0", "cs1", "cs2", "cs3", "cs4", "cs5", "cs6", "cs7",
		"be", "ef", "va", "le",
		"af11", "af12", "af13", "af21", "af22", "af23",
		"af31", "af32", "af33", "af41", "af42", "af43"
	};

	if (!s)
		return false;
	while (*s == ' ' || *s == '\t')
		s++;
	if (!*s)
		return false;

	bool neg = false;
	if (strncmp(s, "!=", 2) == 0) {
		neg = true;
		s += 2;
		while (*s == ' ' || *s == '\t')
			s++;
	}
	char tok[16];
	size_t tl = 0U;
	while (s[tl] && s[tl] != ' ' && s[tl] != '\t') {
		if (tl + 1U >= sizeof(tok))
			return false;
		tok[tl] = (char)tolower((unsigned char)s[tl]);
		tl++;
	}
	tok[tl] = '\0';
	const char *rest = s + tl;
	while (*rest == ' ' || *rest == '\t')
		rest++;
	if (tl == 0U || *rest != '\0')
		return false;

	bool ok = false;
	uint32_t dval = 0U;
	if (zc_parse_u32_strict(tok, 0U, 63U, &dval)) {
		ok = true;
	} else if (strncmp(tok, "0x", 2) == 0 && tl >= 3U && tl <= 4U) {
		char *endp = NULL;
		unsigned long hv = strtoul(tok + 2, &endp, 16);
		if (endp && *endp == '\0' && hv <= 63UL) {
			dval = (uint32_t)hv;
			snprintf(tok, sizeof(tok), "0x%02x", dval);
			ok = true;
		}
	} else {
		for (size_t i = 0; i < sizeof(k_dscp_names) / sizeof(k_dscp_names[0]); i++) {
			if (strcmp(tok, k_dscp_names[i]) == 0) {
				ok = true;
				break;
			}
		}
	}
	if (!ok)
		return false;
	if (out && out_sz > 0U) {
		int n = neg ? snprintf(out, out_sz, "!= %s", tok) :
			      snprintf(out, out_sz, "%s", tok);
		if (n <= 0 || (size_t)n >= out_sz)
			return false;
	}
	return true;
}

static bool zc_valid_dscp(const char *s)
{
	return zc_format_dscp(s, NULL, 0U);
}

static bool zc_valid_nft_addr_expr(const char *val, bool is_v6)
{
	if (!zc_valid_token_no_ctrl(val, 96U))
		return false;
	if (val[0] == '@') {
		size_t n = strlen(val);
		if (n < 2U || n > 48U)
			return false;
		for (size_t i = 1U; i < n; i++) {
			unsigned char c = (unsigned char)val[i];
			if (!(isalnum(c) || c == '_'))
				return false;
		}
		return true;
	}
	if (is_v6 && strncmp(val, "::", 2) == 0 && strstr(val, "/::") != NULL) {
		const char *sl = strchr(val, '/');
		if (!sl || strchr(sl + 1, '/') != NULL)
			return false;
		char lhs[64];
		size_t ll = (size_t)(sl - val);
		if (ll == 0U || ll >= sizeof(lhs))
			return false;
		memcpy(lhs, val, ll);
		lhs[ll] = '\0';
		unsigned char b1[16], b2[16];
		return inet_pton(AF_INET6, lhs, b1) == 1 &&
		       inet_pton(AF_INET6, sl + 1, b2) == 1;
	}
	int af = 0;
	if (!zc_valid_ip_or_cidr_ex(val, true, false, &af))
		return false;
	return is_v6 ? (af == AF_INET6) : (af == AF_INET);
}

struct arp_entry {
	char ip[64];
	uint8_t mac[6];
};

struct lease_entry {
	uint8_t mac[6];
	char ip[64];
	char hostname[64];
};

static size_t load_arp_table(struct arp_entry *out, size_t cap)
{
	char rel[384], line[256];
	FILE *fp = fopen(zc_rel_path("/proc/net/arp", rel, sizeof(rel)), "r");
	size_t n = 0;

	if (!fp)
		return 0;
	if (!fgets(line, sizeof(line), fp)) {
		fclose(fp);
		return 0;
	}
	while (fgets(line, sizeof(line), fp) && n < cap) {
		char ip_s[64], hw_s[32], fl_s[32], mac_s[32];
		uint8_t mac[6];

		if (sscanf(line, "%63s %31s %31s %31s",
			   ip_s, hw_s, fl_s, mac_s) != 4)
			continue;
		if (strcmp(fl_s, "0x0") == 0)
			continue;
		if (!parse_mac_str(mac_s, mac))
			continue;
		snprintf(out[n].ip, sizeof(out[n].ip), "%s", ip_s);
		memcpy(out[n].mac, mac, 6);
		n++;
	}
	fclose(fp);
	return n;
}

static size_t load_dhcp_leases(struct lease_entry *out, size_t cap)
{
	char rel[384], line[320];
	FILE *fp = fopen(zc_rel_path(DHCP_LEASES_PATH, rel, sizeof(rel)), "r");
	size_t n = 0;

	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp) && n < cap) {
		unsigned long long exp_ts = 0;
		char mac_s[32], ip_s[64], host_s[64];
		uint8_t mac[6];

		if (sscanf(line, "%llu %31s %63s %63s",
			   &exp_ts, mac_s, ip_s, host_s) != 4)
			continue;
		if (!parse_mac_str(mac_s, mac))
			continue;
		memcpy(out[n].mac, mac, 6);
		snprintf(out[n].ip, sizeof(out[n].ip), "%s", ip_s);
		if (strcmp(host_s, "*") == 0)
			out[n].hostname[0] = '\0';
		else
			snprintf(out[n].hostname, sizeof(out[n].hostname), "%s", host_s);
		n++;
	}
	fclose(fp);
	return n;
}

static size_t parse_ipv6_neigh_text(const char *text, struct arp_entry *out, size_t cap)
{
	size_t n = 0;

	if (!text || !*text || !out || cap == 0)
		return 0;

	char *dup = strdup(text);
	if (!dup)
		return 0;

	char *save_ln = NULL;
	for (char *ln = strtok_r(dup, "\r\n", &save_ln);
	     ln && n < cap;
	     ln = strtok_r(NULL, "\r\n", &save_ln)) {
		char *save_tok = NULL;
		char *ip_s = strtok_r(ln, " \t", &save_tok);
		if (!ip_s || !strchr(ip_s, ':'))
			continue;
		if (strncasecmp(ip_s, "fe80:", 5) == 0 ||
		    strncasecmp(ip_s, "ff", 2) == 0)
			continue;
		struct in6_addr a6;
		if (inet_pton(AF_INET6, ip_s, &a6) != 1)
			continue;

		char *mac_s = NULL;
		char *last_tok = NULL;
		for (char *tok = strtok_r(NULL, " \t", &save_tok);
		     tok;
		     tok = strtok_r(NULL, " \t", &save_tok)) {
			if (strcmp(tok, "lladdr") == 0) {
				mac_s = strtok_r(NULL, " \t", &save_tok);
				last_tok = mac_s;
			} else {
				last_tok = tok;
			}
		}
		if (!mac_s)
			continue;
		if (last_tok &&
		    (strcasecmp(last_tok, "FAILED") == 0 ||
		     strcasecmp(last_tok, "INCOMPLETE") == 0))
			continue;

		uint8_t mac[6];
		if (!parse_mac_str(mac_s, mac))
			continue;
		snprintf(out[n].ip, sizeof(out[n].ip), "%s", ip_s);
		memcpy(out[n].mac, mac, 6);
		n++;
	}

	free(dup);
	return n;
}

static size_t load_ipv6_neigh(struct arp_entry *out, size_t cap)
{
	if (zc_root_prefix()[0]) {
		char rel[384];
		FILE *fp = fopen(zc_rel_path("/tmp/sqm-npu-neigh6.txt", rel, sizeof(rel)), "r");
		if (!fp)
			return 0;
		struct zc_buf tb;
		zc_buf_init(&tb, 1024);
		char buf[1024];
		size_t nr;
		while ((nr = fread(buf, 1, sizeof(buf), fp)) > 0)
			zc_buf_putn(&tb, buf, nr);
		fclose(fp);
		size_t n = parse_ipv6_neigh_text(tb.data, out, cap);
		zc_buf_free(&tb);
		return n;
	}

	const char *ip_bin = NULL;
	if (access("/sbin/ip", X_OK) == 0)
		ip_bin = "/sbin/ip";
	else if (access("/usr/sbin/ip", X_OK) == 0)
		ip_bin = "/usr/sbin/ip";
	else
		return 0;

	char *argv[] = { (char *)ip_bin, "-6", "neigh", "show", NULL };
	struct zc_buf nb;
	zc_buf_init(&nb, 2048);
	size_t n = 0;
	if (zc_exec_capture(argv, &nb) == 0 && nb.data)
		n = parse_ipv6_neigh_text(nb.data, out, cap);
	zc_buf_free(&nb);
	return n;
}

static bool resolve_mac_or_ip(const char *arg, uint8_t mac_out[6],
			      char ip_out[64])
{
	struct arp_entry arps[256];
	size_t narp;

	ip_out[0] = '\0';
	if (parse_mac_str(arg, mac_out)) {
		narp = load_arp_table(arps, 256);
		for (size_t i = 0; i < narp; i++) {
			if (memcmp(arps[i].mac, mac_out, 6) == 0) {
				snprintf(ip_out, 64, "%s", arps[i].ip);
				break;
			}
		}
		return true;
	}

	narp = load_arp_table(arps, 256);
	for (size_t i = 0; i < narp; i++) {
		if (strcmp(arps[i].ip, arg) == 0) {
			memcpy(mac_out, arps[i].mac, 6);
			snprintf(ip_out, 64, "%s", arg);
			return true;
		}
	}

	struct lease_entry leases[256];
	size_t nlease = load_dhcp_leases(leases, 256);
	for (size_t i = 0; i < nlease; i++) {
		if (strcmp(leases[i].ip, arg) == 0) {
			memcpy(mac_out, leases[i].mac, 6);
			snprintf(ip_out, 64, "%s", arg);
			return true;
		}
	}

	struct zc_uci_doc doc;
	if (zc_uci_load(SQM_UCI_PATH, &doc) == 0) {
		for (const struct zc_uci_sec *s = doc.secs; s; s = s->next) {
			if (strcmp(s->type, "host_limit") != 0)
				continue;
			const char *sip = zc_uci_get(s, "ip", "");
			const char *smac = zc_uci_get(s, "mac", "");
			if (strcmp(sip, arg) == 0 && parse_mac_str(smac, mac_out)) {
				snprintf(ip_out, 64, "%s", arg);
				zc_uci_free(&doc);
				return true;
			}
		}
		zc_uci_free(&doc);
	}
	return false;
}

static bool parse_weights_str(const char *s, uint32_t weights[8])
{
	char buf[256], *save = NULL;
	int idx = 0;

	if (!s || !*s) {
		memcpy(weights, g_default_weights, sizeof(g_default_weights));
		return true;
	}
	snprintf(buf, sizeof(buf), "%s", s);
	for (char *tok = strtok_r(buf, " ,\t", &save); tok && idx < 8;
	     tok = strtok_r(NULL, " ,\t", &save)) {
		unsigned long v = strtoul(tok, NULL, 10);
		if (v < 1UL || v > 262143UL) {
			memcpy(weights, g_default_weights, sizeof(g_default_weights));
			return false;
		}
		weights[idx++] = (uint32_t)v;
	}
	if (idx != 8) {
		memcpy(weights, g_default_weights, sizeof(g_default_weights));
		return false;
	}
	return true;
}

static uint32_t count_custom_oaf_lines(const char *path)
{
	char rel[384], line[1024];
	FILE *fp = fopen(zc_rel_path(path, rel, sizeof(rel)), "r");
	uint32_t cnt = 0;

	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp)) {
		char *p = line;
		while (*p && isspace((unsigned char)*p))
			p++;
		if (*p && *p != '#')
			cnt++;
	}
	fclose(fp);
	return cnt;
}

struct parsed_mac_pol {
	uint8_t  mac[6];
	uint8_t  action; /* 1=block, 2=low, 3=vip, 4=queue */
	uint8_t  days_mask;
	uint8_t  target_q;
	uint8_t  flags;  /* BIT(3)=QUIC_DROP, BIT(4)=GUARD_DOH */
	uint16_t start_min;
	uint16_t end_min;
	uint16_t cat_mask;
	uint16_t app_ids[ZTE_NPU_SQM_RULE_APPS_MAX];
	uint32_t quota_min;
	uint32_t quota_mb;
	uint32_t up_kbps;
	uint32_t down_kbps;
	bool     active_now;
	bool     has_l7_or_quota;
	char     sec_id[40];
	char     name[48];
};

struct parsed_app_limit {
	char     sec_id[40];
	char     name[48];
	bool     has_mac;
	uint8_t  mac[6];
	uint8_t  cat_id;
	uint16_t app_id;
	uint32_t up_kbps;
	uint32_t down_kbps;
};

static void parse_pol_u16_tokens(const char *raw, uint16_t *cat_mask_io,
				 uint16_t *apps_io, size_t *napp_io, bool is_cat)
{
	if (!raw || !*raw)
		return;
	const char *p = raw;
	while (*p) {
		while (*p && (isspace((unsigned char)*p) || *p == ',' || *p == ';'))
			p++;
		if (!*p)
			break;
		char *end = NULL;
		unsigned long v = strtoul(p, &end, 0);
		if (end == p) {
			while (*p && !isspace((unsigned char)*p) && *p != ',' && *p != ';')
				p++;
			continue;
		}
		if (is_cat) {
			if (v >= 1UL && v <= 12UL && cat_mask_io)
				*cat_mask_io |= (uint16_t)(1U << v);
		} else if (v >= 1UL && v <= 65535UL && apps_io && napp_io &&
			   *napp_io < ZTE_NPU_SQM_RULE_APPS_MAX) {
			bool dup = false;
			for (size_t k = 0; k < *napp_io; k++) {
				if (apps_io[k] == (uint16_t)v) {
					dup = true;
					break;
				}
			}
			if (!dup)
				apps_io[(*napp_io)++] = (uint16_t)v;
		}
		p = end;
	}
}

static size_t collect_uci_mac_policies(const struct zc_uci_doc *doc,
				       int cur_wday, int cur_min,
				       struct parsed_mac_pol *out, size_t cap)
{
	size_t n = 0;

	if (!doc || !out)
		return 0;
	for (const struct zc_uci_sec *s = doc->secs; s && n < cap; s = s->next) {
		if (strcmp(s->type, "mac_policy") != 0)
			continue;
		if (!zc_uci_get_bool(s, "enabled", true))
			continue;

		uint8_t mac[6];
		if (!parse_mac_str(zc_uci_get(s, "mac", ""), mac))
			continue;

		const char *mode_s = zc_uci_get(s, "mode", "block");
		uint8_t act = 0, tq = 1U;
		if (!strcasecmp(mode_s, "block") || !strcasecmp(mode_s, "drop")) {
			act = 1U;
		} else if (!strcasecmp(mode_s, "low") || !strcasecmp(mode_s, "throttle")) {
			act = 2U;
		} else if (!strcasecmp(mode_s, "vip") || !strcasecmp(mode_s, "priority")) {
			act = 3U;
			tq = (uint8_t)(zc_uci_get_u32(s, "target_queue", 1U) & 7U);
		} else if (!strcasecmp(mode_s, "queue")) {
			act = 4U;
			tq = (uint8_t)(zc_uci_get_u32(s, "target_queue", 1U) & 7U);
		} else if ((mode_s[0] == 'q' || mode_s[0] == 'Q') &&
			   mode_s[1] >= '0' && mode_s[1] <= '7' && mode_s[2] == '\0') {
			act = 4U;
			tq = (uint8_t)(mode_s[1] - '0');
		}
		if (act == 0U)
			continue;

		uint16_t st_m = 0, en_m = 1440U;
		if (!parse_hhmm_minutes(zc_uci_get(s, "start_time", "00:00"), &st_m, 0U) ||
		    !parse_hhmm_minutes(zc_uci_get(s, "end_time", "24:00"), &en_m, 1440U))
			continue;

		uint8_t dmask = parse_weekdays_mask(zc_uci_get(s, "weekdays", "all"));
		uint32_t up_k = zc_uci_get_u32(s, "up_kbps", (act == 2U) ? 256U : 0U);
		uint32_t dn_k = zc_uci_get_u32(s, "down_kbps", (act == 2U) ? 512U : 0U);
		if (act == 2U) {
			if (up_k < 64U)
				up_k = 64U;
			if (dn_k < 64U)
				dn_k = 64U;
		} else {
			up_k = 0U;
			dn_k = 0U;
		}

		uint16_t cat_mask = 0U;
		uint16_t app_ids[ZTE_NPU_SQM_RULE_APPS_MAX] = { 0 };
		size_t napp = 0U;
		uint32_t cm_raw = zc_uci_get_u32(s, "cat_mask", 0U);
		if (cm_raw > 0U)
			cat_mask |= (uint16_t)(cm_raw & 0x1ffeU);
		for (const struct zc_uci_opt *o = s->opts; o; o = o->next) {
			if (!o->val || !*o->val)
				continue;
			if (!strcmp(o->key, "cats") || !strcmp(o->key, "cat_ids"))
				parse_pol_u16_tokens(o->val, &cat_mask, NULL, NULL, true);
			else if (!strcmp(o->key, "apps") || !strcmp(o->key, "app_ids"))
				parse_pol_u16_tokens(o->val, NULL, app_ids, &napp, false);
		}

		uint32_t q_min = zc_uci_get_u32(s, "quota_min", 0U);
		uint32_t q_mb = zc_uci_get_u32(s, "quota_mb", 0U);
		bool quic_fb = zc_uci_get_bool(s, "quic_fallback",
					       (cat_mask != 0U || napp > 0U));
		bool guard_doh = zc_uci_get_bool(s, "block_doh", false);

		struct parsed_mac_pol *mp = &out[n++];
		memset(mp, 0, sizeof(*mp));
		memcpy(mp->mac, mac, 6);
		mp->action = act;
		mp->days_mask = dmask;
		mp->target_q = tq & 7U;
		mp->flags = (quic_fb ? 0x08U : 0U) | (guard_doh ? 0x10U : 0U);
		mp->start_min = st_m;
		mp->end_min = en_m;
		mp->cat_mask = cat_mask;
		memcpy(mp->app_ids, app_ids, sizeof(mp->app_ids));
		mp->quota_min = q_min;
		mp->quota_mb = q_mb;
		mp->up_kbps = up_k;
		mp->down_kbps = dn_k;
		mp->has_l7_or_quota = (cat_mask != 0U || napp > 0U ||
				       q_min > 0U || q_mb > 0U);
		mp->active_now = time_window_is_active(dmask, st_m, en_m,
						       cur_wday, cur_min);
		if (s->name)
			snprintf(mp->sec_id, sizeof(mp->sec_id), "%s", s->name);
		snprintf(mp->name, sizeof(mp->name), "%s",
			 zc_uci_get(s, "name", ""));
	}
	return n;
}

static size_t collect_uci_app_limits(const struct zc_uci_doc *doc,
				     struct parsed_app_limit *out, size_t cap)
{
	size_t n = 0;

	if (!doc || !out)
		return 0;
	for (const struct zc_uci_sec *s = doc->secs; s && n < cap; s = s->next) {
		if (strcmp(s->type, "app_limit") != 0)
			continue;
		if (!zc_uci_get_bool(s, "enabled", true))
			continue;
		uint32_t aid = zc_uci_get_u32(s, "app_id", 0U);
		uint32_t cid = zc_uci_get_u32(s, "cat_id", 0U);
		uint32_t up_k = zc_uci_get_u32(s, "up_kbps", 0U);
		uint32_t dn_k = zc_uci_get_u32(s, "down_kbps", 0U);
		if ((aid == 0U && (cid == 0U || cid > 12U)) ||
		    aid > 65535U || (up_k == 0U && dn_k == 0U))
			continue;
		uint8_t mac[6] = { 0 };
		bool has_mac = false;
		const char *ms = zc_uci_get(s, "mac", "");
		if (ms && *ms && strcasecmp(ms, "any") != 0 && strcmp(ms, "*") != 0) {
			if (!parse_mac_str(ms, mac))
				continue;
			has_mac = true;
		}
		struct parsed_app_limit *al = &out[n++];
		memset(al, 0, sizeof(*al));
		if (s->name)
			snprintf(al->sec_id, sizeof(al->sec_id), "%s", s->name);
		snprintf(al->name, sizeof(al->name), "%s", zc_uci_get(s, "name", ""));
		al->has_mac = has_mac;
		if (has_mac)
			memcpy(al->mac, mac, 6);
		al->app_id = (uint16_t)aid;
		al->cat_id = (uint8_t)(cid <= 12U ? cid : 0U);
		al->up_kbps = up_k;
		al->down_kbps = dn_k;
	}
	return n;
}

static void emit_kernel_mac_policy_line(struct zc_buf *kcmd,
					const struct parsed_mac_pol *mp)
{
	char ms[20], act_buf[16], apps_buf[64];
	size_t off = 0;

	format_mac_str(mp->mac, ms);
	if (mp->action == 1U)
		snprintf(act_buf, sizeof(act_buf), "block");
	else if (mp->action == 2U)
		snprintf(act_buf, sizeof(act_buf), "low");
	else if (mp->action == 4U)
		snprintf(act_buf, sizeof(act_buf), "q%u", (unsigned int)(mp->target_q & 7U));
	else if ((mp->target_q & 7U) != 1U)
		snprintf(act_buf, sizeof(act_buf), "q%u", (unsigned int)(mp->target_q & 7U));
	else
		snprintf(act_buf, sizeof(act_buf), "vip");

	apps_buf[0] = '\0';
	for (size_t a = 0; a < ZTE_NPU_SQM_RULE_APPS_MAX && mp->app_ids[a] != 0U; a++) {
		int w = snprintf(apps_buf + off, sizeof(apps_buf) - off,
				 "%s%u", a ? "," : "", (unsigned int)mp->app_ids[a]);
		if (w > 0 && off + (size_t)w < sizeof(apps_buf))
			off += (size_t)w;
	}
	if (!apps_buf[0])
		snprintf(apps_buf, sizeof(apps_buf), "-");

	zc_buf_printf(kcmd,
		      "mac-policy add %s %s 0x%02x %u %u %u %u 0x%x %s %u %u 0x%02x\n",
		      ms, act_buf,
		      (unsigned int)mp->days_mask,
		      (unsigned int)mp->start_min,
		      (unsigned int)mp->end_min,
		      mp->up_kbps, mp->down_kbps,
		      (unsigned int)mp->cat_mask,
		      apps_buf,
		      mp->quota_min, mp->quota_mb,
		      (unsigned int)mp->flags);
}

static void emit_kernel_app_limits(const struct zc_uci_doc *doc, struct zc_buf *kcmd)
{
	struct parsed_app_limit alims[128];
	size_t n = collect_uci_app_limits(doc, alims, 128);

	zc_buf_puts(kcmd, "flow-cap clear-l7\n");
	for (size_t i = 0; i < n; i++) {
		char lip[28], tag[24];
		if (alims[i].has_mac) {
			char ms[20];
			format_mac_str(alims[i].mac, ms);
			snprintf(lip, sizeof(lip), "mac:%s", ms);
		} else {
			snprintf(lip, sizeof(lip), "any");
		}
		if (alims[i].app_id > 0U)
			snprintf(tag, sizeof(tag), "app:%u", (unsigned int)alims[i].app_id);
		else
			snprintf(tag, sizeof(tag), "cat:%u", (unsigned int)alims[i].cat_id);
		zc_buf_printf(kcmd,
			      "flow-cap set group any %s any any any %u %u 0 %s\n",
			      lip, alims[i].up_kbps, alims[i].down_kbps, tag);
	}
}

static void find_static_host_limit(const struct zc_uci_doc *doc,
				   const uint8_t mac[6],
				   uint32_t *up_out, uint32_t *dn_out)
{
	*up_out = 0U;
	*dn_out = 0U;
	if (!doc)
		return;
	for (const struct zc_uci_sec *s = doc->secs; s; s = s->next) {
		if (strcmp(s->type, "host_limit") != 0)
			continue;
		uint8_t m[6];
		if (!parse_mac_str(zc_uci_get(s, "mac", ""), m))
			continue;
		if (memcmp(m, mac, 6) == 0) {
			*up_out = zc_uci_get_u32(s, "up_kbps", 0U);
			*dn_out = zc_uci_get_u32(s, "down_kbps", 0U);
			return;
		}
	}
}

static void find_client_limit_entry(const struct zc_uci_doc *cl_doc,
				    const uint8_t mac[6],
				    uint64_t *up_bps_out, uint64_t *dn_bps_out)
{
	*up_bps_out = 0ULL;
	*dn_bps_out = 0ULL;
	if (!cl_doc)
		return;
	for (const struct zc_uci_sec *s = cl_doc->secs; s; s = s->next) {
		if (strcmp(s->type, "client") != 0)
			continue;
		uint8_t m[6];
		if (!parse_mac_str(zc_uci_get(s, "mac", ""), m))
			continue;
		if (memcmp(m, mac, 6) == 0) {
			const char *u = zc_uci_get(s, "upload", "0");
			const char *d = zc_uci_get(s, "download", "0");
			char *eu = NULL, *ed = NULL;
			unsigned long long uv = strtoull(u, &eu, 10);
			unsigned long long dv = strtoull(d, &ed, 10);
			if (eu && eu != u && *eu == '\0' && uv <= 1048576000ULL)
				*up_bps_out = (uint64_t)uv;
			if (ed && ed != d && *ed == '\0' && dv <= 1048576000ULL)
				*dn_bps_out = (uint64_t)dv;
			return;
		}
	}
}

static void reconcile_orphan_mac_policers(const struct zc_uci_doc *doc,
					  const uint8_t (*skip_macs)[6],
					  size_t nskip)
{
	struct zte_npu_clients_resp *resp = calloc(1, sizeof(*resp));
	struct zc_uci_doc cl_doc;
	bool has_cl;

	if (!resp)
		return;
	has_cl = (zc_uci_load("/etc/config/client_limits", &cl_doc) == 0);
	resp->version = ZTE_NPU_CTL_VERSION;
	if (zc_npu_ctl_call(ZTE_NPU_CTL_IOC_GET_CLIENTS, resp, false) == 0) {
		for (uint32_t i = 0;
		     i < resp->count && i < ZTE_NPU_CTL_MAX_CLIENTS; i++) {
			const struct zte_npu_client_entry *ce = &resp->entries[i];
			bool in_skip = false;

			for (size_t j = 0; j < nskip; j++) {
				if (memcmp(ce->mac, skip_macs[j], 6) == 0) {
					in_skip = true;
					break;
				}
			}
			if (in_skip)
				continue;

			uint32_t sup_k = 0U, sdn_k = 0U;
			find_static_host_limit(doc, ce->mac, &sup_k, &sdn_k);
			uint64_t want_up = (uint64_t)sup_k * 125ULL;
			uint64_t want_dn = (uint64_t)sdn_k * 125ULL;
			if (want_up == 0ULL && want_dn == 0ULL && has_cl)
				find_client_limit_entry(&cl_doc, ce->mac,
							&want_up, &want_dn);
			if (ce->upload_bps != want_up ||
			    ce->download_bps != want_dn) {
				struct zte_npu_client_req creq;
				memset(&creq, 0, sizeof(creq));
				memcpy(creq.mac, ce->mac, 6);
				creq.upload_bps = want_up;
				creq.download_bps = want_dn;
				(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_SET_CLIENT,
						      &creq, true);
			}
		}
	}
	if (has_cl)
		zc_uci_free(&cl_doc);
	free(resp);
}

/*
 * Synchronize active time-scheduled MAC policies to:
 *   1. Kernel timezone offset (`config tz_offset_min=...`)
 *   2. fw4 / nftables `inet zte_sqm` `@zte_mac_block`, `@zte_block_ip4`, `@zte_block_ip6`, `@zte_mac_vip`
 *   3. ZX279133 NPU hardware MAC policer (`ZTE_NPU_CTL_IOC_SET_CLIENT`) for `low` mode
 * Zero NAND writes: state cache lives exclusively in `/var/run/sqm-npu-mac-pol.state`.
 */
struct eff_mac_pol {
	uint8_t mac[6];
	uint8_t act;
	bool    no_quic;
	bool    no_doh;
	uint32_t up_k;
	uint32_t dn_k;
};

static size_t dedup_effective_mac_policies(const struct parsed_mac_pol *pols,
					   size_t npol,
					   struct eff_mac_pol *eff,
					   bool *has_block_out)
{
	size_t neff = 0;
	bool has_block = false;

	for (size_t i = 0; i < npol; i++) {
		size_t idx = neff;
		for (size_t j = 0; j < neff; j++) {
			if (memcmp(eff[j].mac, pols[i].mac, 6) == 0) {
				idx = j;
				break;
			}
		}
		if (idx == neff) {
			memset(&eff[neff], 0, sizeof(eff[neff]));
			memcpy(eff[neff].mac, pols[i].mac, 6);
			neff++;
		}
		if (!pols[i].active_now)
			continue;
		if (pols[i].flags & 0x08U)
			eff[idx].no_quic = true;
		if (pols[i].flags & 0x10U)
			eff[idx].no_doh = true;
		/* L7-scoped or quota rules are enforced per-flow in nf_flow_table_sqm */
		if (pols[i].has_l7_or_quota)
			continue;
		/* Whole-MAC priority: 1(block) > 2(low) > 3/4(vip/queue) */
		uint8_t cur_a = eff[idx].act;
		uint8_t new_a = (pols[i].action == 4U) ? 3U : pols[i].action;
		bool take = (cur_a == 0U) ||
			    (new_a == 1U) ||
			    (new_a == 2U && cur_a != 1U);
		if (take) {
			eff[idx].act = new_a;
			eff[idx].up_k = pols[i].up_kbps;
			eff[idx].dn_k = pols[i].down_kbps;
		}
	}
	for (size_t i = 0; i < neff; i++) {
		if (eff[i].act == 1U || eff[i].no_quic || eff[i].no_doh)
			has_block = true;
	}
	if (has_block_out)
		*has_block_out = has_block;
	return neff;
}

static void mix_neigh_sig_item(uint64_t *sum_h, uint64_t *xor_h,
			       const uint8_t mac[6], uint8_t tag,
			       const void *addr_bin, size_t addr_len)
{
	uint8_t buf[24];
	size_t n = 0;

	memcpy(buf, mac, 6);
	buf[6] = tag;
	n = 7U;
	if (addr_bin && addr_len > 0U && n + addr_len <= sizeof(buf)) {
		memcpy(buf + n, addr_bin, addr_len);
		n += addr_len;
	}
	uint64_t mix = 0xcbf29ce484222325ULL;
	for (size_t i = 0; i < n; i++) {
		mix ^= (uint64_t)buf[i];
		mix *= 0x100000001b3ULL;
	}
	mix ^= (mix >> 32) ^ ((uint64_t)zc_crc32_ieee(buf, n) << 17);
	*sum_h += mix;
	*xor_h ^= mix;
}

static void compute_blocked_neigh_sig(const struct eff_mac_pol *eff, size_t neff,
				      const struct arp_entry *arps, size_t narp,
				      const struct lease_entry *leases, size_t nlease,
				      const struct arp_entry *neigh6, size_t nneigh6,
				      uint64_t *sum_out, uint64_t *xor_out)
{
	uint64_t sum_h = 0ULL, xor_h = 0ULL;

	for (size_t i = 0; i < neff; i++) {
		if (eff[i].act != 1U)
			continue;
		for (size_t a = 0; a < narp; a++) {
			struct in_addr v4;
			if (memcmp(arps[a].mac, eff[i].mac, 6) == 0 &&
			    inet_pton(AF_INET, arps[a].ip, &v4) == 1)
				mix_neigh_sig_item(&sum_h, &xor_h, eff[i].mac, 4U, &v4, sizeof(v4));
		}
		for (size_t l = 0; l < nlease; l++) {
			struct in_addr v4;
			if (memcmp(leases[l].mac, eff[i].mac, 6) == 0 &&
			    inet_pton(AF_INET, leases[l].ip, &v4) == 1)
				mix_neigh_sig_item(&sum_h, &xor_h, eff[i].mac, 4U, &v4, sizeof(v4));
		}
		for (size_t v = 0; v < nneigh6; v++) {
			struct in6_addr v6;
			if (memcmp(neigh6[v].mac, eff[i].mac, 6) == 0 &&
			    inet_pton(AF_INET6, neigh6[v].ip, &v6) == 1)
				mix_neigh_sig_item(&sum_h, &xor_h, eff[i].mac, 6U, &v6, sizeof(v6));
		}
	}
	*sum_out = sum_h;
	*xor_out = xor_h;
}

static void append_mac_nft_set_elements(struct zc_buf *nb,
					const struct eff_mac_pol *eff, size_t neff,
					const struct arp_entry *arps, size_t narp,
					const struct lease_entry *leases, size_t nlease,
					const struct arp_entry *neigh6, size_t nneigh6,
					bool include_vip)
{
	for (size_t i = 0; i < neff; i++) {
		char ms[20];
		format_mac_str(eff[i].mac, ms);
		if (eff[i].act == 1U) {
			zc_buf_printf(nb,
				      "add element inet zte_sqm zte_mac_block { %s }\n",
				      ms);
			for (size_t a = 0; a < narp; a++) {
				int af = 0;
				if (memcmp(arps[a].mac, eff[i].mac, 6) == 0 &&
				    zc_valid_ip_or_cidr_ex(arps[a].ip, false, false, &af) &&
				    af == AF_INET) {
					zc_buf_printf(nb,
						      "add element inet zte_sqm zte_block_ip4 { %s }\n",
						      arps[a].ip);
				}
			}
			for (size_t l = 0; l < nlease; l++) {
				int af = 0;
				if (memcmp(leases[l].mac, eff[i].mac, 6) == 0 &&
				    zc_valid_ip_or_cidr_ex(leases[l].ip, false, false, &af) &&
				    af == AF_INET) {
					zc_buf_printf(nb,
						      "add element inet zte_sqm zte_block_ip4 { %s }\n",
						      leases[l].ip);
				}
			}
			for (size_t v = 0; v < nneigh6; v++) {
				int af = 0;
				if (memcmp(neigh6[v].mac, eff[i].mac, 6) == 0 &&
				    zc_valid_ip_or_cidr_ex(neigh6[v].ip, false, false, &af) &&
				    af == AF_INET6) {
					zc_buf_printf(nb,
						      "add element inet zte_sqm zte_block_ip6 { %s }\n",
						      neigh6[v].ip);
				}
			}
		} else if (include_vip && eff[i].act == 3U) {
			zc_buf_printf(nb,
				      "add element inet zte_sqm zte_mac_vip { %s }\n",
				      ms);
		}
		if (eff[i].no_quic && eff[i].act != 1U) {
			zc_buf_printf(nb,
				      "add element inet zte_sqm zte_mac_noquic { %s }\n",
				      ms);
		}
		if (eff[i].no_doh && eff[i].act != 1U) {
			zc_buf_printf(nb,
				      "add element inet zte_sqm zte_mac_nodoh { %s }\n",
				      ms);
		}
	}
}

static void save_mac_guard_sig_file(const struct zc_buf *sig_buf)
{
	char st_rel[384], dir_rel[384], tmp_s[432];
	const char *st_path = zc_rel_path(MAC_GUARD_STATE_PATH, st_rel, sizeof(st_rel));

	if (!sig_buf || sig_buf->oom || !sig_buf->data)
		return;
	(void)mkdir(zc_rel_path("/var/run", dir_rel, sizeof(dir_rel)), 0755);
	int tn = snprintf(tmp_s, sizeof(tmp_s), "%s.tmp.%d", st_path, (int)getpid());
	if (tn <= 0 || (size_t)tn >= sizeof(tmp_s))
		return;
	FILE *wf = fopen(tmp_s, "wb");
	if (!wf)
		return;
	size_t nw = sig_buf->len ? fwrite(sig_buf->data, 1, sig_buf->len, wf) : 0U;
	if (fclose(wf) == 0 && nw == sig_buf->len)
		(void)rename(tmp_s, st_path);
	else
		(void)unlink(tmp_s);
}

static int sync_mac_policy_collect_and_apply_policers(const struct zc_uci_doc *doc,
						      const struct eff_mac_pol *eff,
						      size_t neff)
{
	uint64_t eff_up_bps[ZTE_NPU_SQM_MAX_MPOL_BATCH];
	uint64_t eff_dn_bps[ZTE_NPU_SQM_MAX_MPOL_BATCH];
	uint8_t skip_macs[ZTE_NPU_SQM_MAX_MPOL_BATCH][6];
	struct zc_uci_doc cl_doc;
	bool has_cl = (zc_uci_load("/etc/config/client_limits", &cl_doc) == 0);
	bool need_mac_flag = false;

	for (size_t i = 0; i < neff; i++) {
		uint32_t up_k = 0U, dn_k = 0U;
		uint64_t up_bps = 0ULL, dn_bps = 0ULL;
		memcpy(skip_macs[i], eff[i].mac, 6);
		if (eff[i].act == 2U) {
			up_bps = (uint64_t)eff[i].up_k * 125ULL;
			dn_bps = (uint64_t)eff[i].dn_k * 125ULL;
		} else {
			find_static_host_limit(doc, eff[i].mac, &up_k, &dn_k);
			up_bps = (uint64_t)up_k * 125ULL;
			dn_bps = (uint64_t)dn_k * 125ULL;
			if (up_bps == 0ULL && dn_bps == 0ULL && has_cl)
				find_client_limit_entry(&cl_doc, eff[i].mac,
							&up_bps, &dn_bps);
		}
		eff_up_bps[i] = up_bps;
		eff_dn_bps[i] = dn_bps;
		if (up_bps > 0ULL || dn_bps > 0ULL)
			need_mac_flag = true;
	}
	if (has_cl)
		zc_uci_free(&cl_doc);
	if (need_mac_flag) {
		struct zte_npu_qos_op_req fl = {
			.version = ZTE_NPU_CTL_VERSION,
			.op = ZTE_NPU_QOS_OP_SET_FLAGS,
			.flags_mask = ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
			.flags_val = ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
		};
		int frc = zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &fl, true);
		if (frc < 0)
			fprintf(stderr,
				"sqm-npu-ctl: enable mac_limit flag failed: %s\n",
				strerror(-frc));
	}
	for (size_t i = 0; i < neff; i++) {
		struct zte_npu_client_req creq;
		memset(&creq, 0, sizeof(creq));
		memcpy(creq.mac, eff[i].mac, 6);
		creq.upload_bps = eff_up_bps[i];
		creq.download_bps = eff_dn_bps[i];
		int crc = zc_npu_ctl_call(ZTE_NPU_CTL_IOC_SET_CLIENT, &creq, true);
		if (crc < 0 && crc != -ENOENT) {
			char ms[20];
			format_mac_str(eff[i].mac, ms);
			fprintf(stderr,
				"sqm-npu-ctl: apply mac policer %s failed: %s\n",
				ms, strerror(-crc));
		}
	}
	reconcile_orphan_mac_policers(doc, skip_macs, neff);
	return 0;
}

static int sync_mac_policy_runtime(const struct zc_uci_doc *opt_doc, bool force_apply)
{
	struct zc_uci_doc local_doc;
	const struct zc_uci_doc *doc = opt_doc;
	bool loaded_local = false;

	if (!doc) {
		if (zc_uci_load(SQM_UCI_PATH, &local_doc) < 0)
			return 0;
		doc = &local_doc;
		loaded_local = true;
	}

	struct tm lt;
	int tz_min = local_tz_offset_minutes(&lt);
	int cur_wday = lt.tm_wday;
	int cur_min = lt.tm_hour * 60 + lt.tm_min;

	struct parsed_mac_pol pols[ZTE_NPU_SQM_MAX_MPOL_BATCH];
	size_t npol = collect_uci_mac_policies(doc, cur_wday, cur_min,
					       pols, ZTE_NPU_SQM_MAX_MPOL_BATCH);

	const struct zc_uci_sec *wan = zc_uci_find_named(doc, "wan", "wan");
	bool wan_en = wan && zc_uci_get_bool(wan, "enabled", false);
	bool is_smart = wan_en && strcasecmp(zc_uci_get(wan, "profile", "smart"), "balanced") != 0;
	if (!wan_en && npol == 0U) {
		if (loaded_local)
			zc_uci_free(&local_doc);
		return 0;
	}

	struct eff_mac_pol eff[ZTE_NPU_SQM_MAX_MPOL_BATCH];
	bool has_block = false;
	size_t neff = dedup_effective_mac_policies(pols, npol, eff, &has_block);

	struct arp_entry *arps = has_block ? calloc(128, sizeof(*arps)) : NULL;
	size_t narp = arps ? load_arp_table(arps, 128) : 0U;
	struct lease_entry *leases = has_block ? calloc(128, sizeof(*leases)) : NULL;
	size_t nlease = leases ? load_dhcp_leases(leases, 128) : 0U;
	struct arp_entry *neigh6 = has_block ? calloc(128, sizeof(*neigh6)) : NULL;
	size_t nneigh6 = neigh6 ? load_ipv6_neigh(neigh6, 128) : 0U;
	uint64_t nh_sum = 0ULL, nh_xor = 0ULL;
	if (has_block)
		compute_blocked_neigh_sig(eff, neff, arps, narp, leases, nlease,
					  neigh6, nneigh6, &nh_sum, &nh_xor);

	/* Build deterministic state signature including live IPv4/IPv6 neighbor hash */
	struct zc_buf sig_buf;
	zc_buf_init(&sig_buf, 512);
	zc_buf_printf(&sig_buf, "tz=%d;nh=%016llx_%016llx;",
		      tz_min,
		      (unsigned long long)nh_sum,
		      (unsigned long long)nh_xor);
	for (size_t i = 0; i < neff; i++) {
		char ms[20];
		format_mac_str(eff[i].mac, ms);
		zc_buf_printf(&sig_buf, "%s:%u:%u:%u:%u:%u;",
			      ms, (unsigned int)eff[i].act,
			      eff[i].up_k, eff[i].dn_k,
			      eff[i].no_quic ? 1U : 0U,
			      eff[i].no_doh ? 1U : 0U);
	}
	for (size_t i = 0; i < npol; i++) {
		char ms[20];
		format_mac_str(pols[i].mac, ms);
		zc_buf_printf(&sig_buf, "r%zu=%s:%u:%x:%u:%u:%x:%u:%u:%u:%u:%x;",
			      i, ms, (unsigned int)pols[i].action,
			      (unsigned int)pols[i].days_mask,
			      (unsigned int)pols[i].start_min,
			      (unsigned int)pols[i].end_min,
			      (unsigned int)pols[i].cat_mask,
			      (unsigned int)pols[i].app_ids[0],
			      pols[i].quota_min, pols[i].quota_mb,
			      (unsigned int)pols[i].target_q,
			      (unsigned int)pols[i].flags);
	}

	char st_rel[384];
	const char *st_path = zc_rel_path(MAC_GUARD_STATE_PATH, st_rel, sizeof(st_rel));
	if (!force_apply && !sig_buf.oom && sig_buf.data) {
		FILE *sf = fopen(st_path, "rb");
		if (sf) {
			bool same = false;
			if (fseek(sf, 0, SEEK_END) == 0) {
				long fsz = ftell(sf);
				if (fsz >= 0 && fsz <= 131072L &&
				    (size_t)fsz == sig_buf.len &&
				    fseek(sf, 0, SEEK_SET) == 0) {
					char *old_sig = malloc((size_t)fsz + 1U);
					if (old_sig) {
						size_t nr = fsz > 0 ? fread(old_sig, 1, (size_t)fsz, sf) : 0U;
						old_sig[nr] = '\0';
						same = (nr == (size_t)fsz &&
							memcmp(old_sig, sig_buf.data, (size_t)fsz) == 0);
						free(old_sig);
					}
				}
			}
			fclose(sf);
			if (same) {
				free(arps);
				free(leases);
				free(neigh6);
				zc_buf_free(&sig_buf);
				if (loaded_local)
					zc_uci_free(&local_doc);
				return 0;
			}
		}
	}

	/* 1. Sync kernel timezone offset & MAC L7/time rules (preserves daily quota counters) */
	{
		struct zc_buf kb;
		zc_buf_init(&kb, 1024);
		zc_buf_printf(&kb, "config tz_offset_min=%d\nmac-policy clear\n", tz_min);
		for (size_t i = 0; i < npol; i++) {
			if (!is_smart && pols[i].action != 1U)
				continue;
			emit_kernel_mac_policy_line(&kb, &pols[i]);
		}
		if (!kb.oom && kb.data)
			(void)zc_npu_sqm_cmd(kb.data, kb.len);
		zc_buf_free(&kb);
	}

	/* 2. Apply MAC policers & clear orphans */
	(void)sync_mac_policy_collect_and_apply_policers(doc, eff, neff);

	/* 3. Single-transaction atomic flush + add on nftables MAC sets */
	if (zc_root_prefix()[0] || access("/usr/sbin/nft", X_OK) == 0) {
		struct zc_buf nb;
		zc_buf_init(&nb, 1024);
		zc_buf_puts(&nb,
			    "flush set inet zte_sqm zte_mac_block\n"
			    "flush set inet zte_sqm zte_block_ip4\n"
			    "flush set inet zte_sqm zte_block_ip6\n"
			    "flush set inet zte_sqm zte_mac_noquic\n"
			    "flush set inet zte_sqm zte_mac_nodoh\n");
		if (is_smart)
			zc_buf_puts(&nb, "flush set inet zte_sqm zte_mac_vip\n");
		append_mac_nft_set_elements(&nb, eff, neff, arps, narp,
					    leases, nlease, neigh6, nneigh6,
					    is_smart);
		if (!nb.oom && nb.data) {
			char *nav[] = { "/usr/sbin/nft", "-f", "-", NULL };
			(void)zc_exec_pipe_stdin(nav, nb.data, nb.len);
		}
		zc_buf_free(&nb);
	}

	free(arps);
	free(leases);
	free(neigh6);

	save_mac_guard_sig_file(&sig_buf);
	zc_buf_free(&sig_buf);
	if (loaded_local)
		zc_uci_free(&local_doc);
	return 0;
}

struct rule_hit {
	char name[64];
	uint64_t pkts;
	uint64_t bytes;
};

static size_t collect_nft_rule_hits(struct rule_hit *out, size_t cap)
{
	if (zc_root_prefix()[0] || access("/usr/sbin/nft", X_OK) != 0)
		return 0;

	char *argv[] = { "/usr/sbin/nft", "list", "table", "inet", "zte_sqm", NULL };
	struct zc_buf nb;
	size_t cnt = 0;

	zc_buf_init(&nb, 2048);
	if (zc_exec_capture(argv, &nb) == 0 && nb.data) {
		char *save = NULL;
		for (char *ln = strtok_r(nb.data, "\n", &save);
		     ln && cnt < cap;
		     ln = strtok_r(NULL, "\n", &save)) {
			const char *cp = strstr(ln, "counter packets ");
			const char *cm = strstr(ln, "comment \"SQM_RULE:");
			if (!cp || !cm)
				continue;
			unsigned long long pk = 0, by = 0;
			if (sscanf(cp, "counter packets %llu bytes %llu", &pk, &by) != 2)
				continue;
			cm += strlen("comment \"SQM_RULE:");
			const char *q = strchr(cm, '"');
			size_t nl = q ? (size_t)(q - cm) : strlen(cm);
			if (nl == 0)
				continue;
			if (nl >= sizeof(out[0].name))
				nl = sizeof(out[0].name) - 1U;

			char rname[64];
			memcpy(rname, cm, nl);
			rname[nl] = '\0';
			bool merged = false;
			for (size_t i = 0; i < cnt; i++) {
				if (strcmp(out[i].name, rname) == 0) {
					out[i].pkts += pk;
					out[i].bytes += by;
					merged = true;
					break;
				}
			}
			if (!merged) {
				snprintf(out[cnt].name, sizeof(out[cnt].name), "%s", rname);
				out[cnt].pkts = pk;
				out[cnt].bytes = by;
				cnt++;
			}
		}
	}
	zc_buf_free(&nb);
	return cnt;
}

static void append_host_limits_json(struct zc_buf *jb,
				    const struct zte_npu_clients_resp *cl_resp)
{
	struct arp_entry arps[256];
	size_t narp = load_arp_table(arps, 256);
	struct zc_uci_doc doc;
	bool have_uci = (zc_uci_load(SQM_UCI_PATH, &doc) == 0);

	zc_buf_puts(jb, "[");
	uint32_t emitted = 0;
	for (uint32_t i = 0; cl_resp && i < cl_resp->count && i < ZTE_NPU_CTL_MAX_CLIENTS; i++) {
		const struct zte_npu_client_entry *ce = &cl_resp->entries[i];
		char mac_s[20], ip_s[64] = "";

		format_mac_str(ce->mac, mac_s);
		for (size_t a = 0; a < narp; a++) {
			if (memcmp(arps[a].mac, ce->mac, 6) == 0) {
				snprintf(ip_s, sizeof(ip_s), "%s", arps[a].ip);
				break;
			}
		}
		if (!ip_s[0] && have_uci) {
			for (const struct zc_uci_sec *s = doc.secs; s; s = s->next) {
				if (strcmp(s->type, "host_limit") != 0)
					continue;
				const char *sm = zc_uci_get(s, "mac", "");
				if (strcasecmp(sm, mac_s) == 0) {
					snprintf(ip_s, sizeof(ip_s), "%s",
						 zc_uci_get(s, "ip", ""));
					break;
				}
			}
		}

		if (emitted++)
			zc_buf_puts(jb, ",");
		zc_buf_puts(jb, "{\"mac\":");
		zc_buf_json_str(jb, mac_s);
		zc_buf_puts(jb, ",\"ip\":");
		zc_buf_json_str(jb, ip_s);
		zc_buf_printf(jb,
			      ",\"slot\":%u,\"programmed\":%s,"
			      "\"up_kbps\":%llu,\"down_kbps\":%llu,\"burst_bytes\":%u}",
			      (unsigned int)ce->slot,
			      ce->programmed ? "true" : "false",
			      (unsigned long long)((ce->upload_bps * 8ULL) / 1000ULL),
			      (unsigned long long)((ce->download_bps * 8ULL) / 1000ULL),
			      (unsigned int)ce->burst_bytes);
	}
	zc_buf_puts(jb, "]");
	if (have_uci)
		zc_uci_free(&doc);
}

static void append_flow_caps_json(struct zc_buf *jb,
				  const struct zc_oaf_catalog *app_cat,
				  const struct zte_npu_sqm_flow_cap_entry *fcaps,
				  uint32_t count)
{
	zc_buf_puts(jb, "[");
	for (uint32_t i = 0; fcaps && i < count; i++) {
		const struct zte_npu_sqm_flow_cap_entry *fc = &fcaps[i];
		char lan_s[64], peer_s[64], mac_s[20] = "", app_n[64] = "", full_n[96] = "";
		bool has_peer_ip = (fc->has_peer & 1U) != 0U;
		bool any_lan = (fc->has_peer & 2U) != 0U;
		bool has_mac = (fc->has_peer & 4U) != 0U;
		const char *pstr = (fc->proto == IPPROTO_TCP) ? "tcp" :
				   (fc->proto == IPPROTO_UDP) ? "udp" : "any";
		const char *fam_s = any_lan ? "dual" :
				    ((fc->family == AF_INET6 || fc->family == 10U) ? "ipv6" : "ipv4");

		if (has_mac) {
			format_mac_str(fc->mac, mac_s);
			snprintf(lan_s, sizeof(lan_s), "mac:%s", mac_s);
		} else if (any_lan) {
			snprintf(lan_s, sizeof(lan_s), "any");
		} else {
			format_family_addr(fc->family, fc->lan_addr, lan_s, sizeof(lan_s));
		}
		if (has_peer_ip && !any_lan)
			format_family_addr(fc->family, fc->peer_addr, peer_s, sizeof(peer_s));
		else
			snprintf(peer_s, sizeof(peer_s), "any");

		if (fc->app_id > 0U) {
			uint8_t rc_cat = 0;
			bool rc_cust = false;
			zc_oaf_resolve_label(app_cat, fc->app_id, fc->cat_id, NULL,
					     &rc_cat, &rc_cust, app_n, sizeof(app_n),
					     full_n, sizeof(full_n));
		} else if (fc->cat_id > 0U && fc->cat_id <= 12U) {
			snprintf(app_n, sizeof(app_n), "%s", zc_oaf_cat_name(fc->cat_id));
			snprintf(full_n, sizeof(full_n), "%s（整类）", app_n);
		}

		if (i > 0)
			zc_buf_puts(jb, ",");
		zc_buf_printf(jb, "{\"id\":%u,\"scope\":\"%s\",\"family\":\"%s\",\"proto\":\"%s\",\"lan\":",
			      (unsigned int)fc->id,
			      fc->scope == 0U ? "flow" : "group",
			      fam_s, pstr);
		zc_buf_json_str(jb, lan_s);
		zc_buf_puts(jb, ",\"mac\":");
		zc_buf_json_str(jb, mac_s);
		zc_buf_printf(jb, ",\"lport\":%u,\"peer\":", (unsigned int)fc->lport);
		zc_buf_json_str(jb, peer_s);
		zc_buf_printf(jb,
			      ",\"pport\":%u,\"cat_id\":%u,\"app_id\":%u,\"app_name\":",
			      (unsigned int)fc->pport,
			      (unsigned int)fc->cat_id,
			      (unsigned int)fc->app_id);
		zc_buf_json_str(jb, full_n[0] ? full_n : app_n);
		zc_buf_printf(jb,
			      ",\"up_kbps\":%llu,\"down_kbps\":%llu,"
			      "\"flows\":%u,\"ttl_s\":%u}",
			      (unsigned long long)fc->up_kbps,
			      (unsigned long long)fc->down_kbps,
			      (unsigned int)fc->flows,
			      (unsigned int)fc->ttl_s);
	}
	zc_buf_puts(jb, "]");
}

static void append_app_limits_json(struct zc_buf *jb,
				   const struct zc_oaf_catalog *app_cat,
				   const struct zc_uci_doc *opt_doc,
				   const struct zte_npu_sqm_flow_cap_entry *fcaps,
				   uint32_t fcap_cnt)
{
	struct zc_uci_doc local_doc;
	const struct zc_uci_doc *doc = opt_doc;
	bool loaded = false;

	if (!doc && zc_uci_load(SQM_UCI_PATH, &local_doc) == 0) {
		doc = &local_doc;
		loaded = true;
	}
	struct parsed_app_limit alims[128];
	size_t n = collect_uci_app_limits(doc, alims, 128);

	zc_buf_puts(jb, "[");
	for (size_t i = 0; i < n; i++) {
		char mac_s[20] = "", app_n[64] = "", full_n[96] = "";
		uint8_t cid = alims[i].cat_id;
		uint32_t bound_flows = 0U, cap_id = 0U;

		if (alims[i].has_mac)
			format_mac_str(alims[i].mac, mac_s);
		if (alims[i].app_id > 0U) {
			bool rc_cust = false;
			zc_oaf_resolve_label(app_cat, alims[i].app_id, cid, NULL,
					     &cid, &rc_cust, app_n, sizeof(app_n),
					     full_n, sizeof(full_n));
		} else {
			snprintf(app_n, sizeof(app_n), "%s", zc_oaf_cat_name(cid));
			snprintf(full_n, sizeof(full_n), "%s（整类）", app_n);
		}
		if (alims[i].name[0])
			snprintf(app_n, sizeof(app_n), "%s", alims[i].name);

		for (uint32_t k = 0; fcaps && k < fcap_cnt; k++) {
			const struct zte_npu_sqm_flow_cap_entry *fc = &fcaps[k];
			bool fc_mac = (fc->has_peer & 4U) != 0U;
			if (fc_mac != alims[i].has_mac)
				continue;
			if (fc_mac && memcmp(fc->mac, alims[i].mac, 6) != 0)
				continue;
			if (alims[i].app_id > 0U && fc->app_id == alims[i].app_id) {
				bound_flows = fc->flows;
				cap_id = fc->id;
				break;
			}
			if (alims[i].app_id == 0U && fc->app_id == 0U &&
			    fc->cat_id == alims[i].cat_id) {
				bound_flows = fc->flows;
				cap_id = fc->id;
				break;
			}
		}

		if (i > 0)
			zc_buf_puts(jb, ",");
		zc_buf_puts(jb, "{\"id\":");
		zc_buf_json_str(jb, alims[i].sec_id);
		zc_buf_printf(jb, ",\"cap_id\":%u,\"app_id\":%u,\"cat_id\":%u,\"cat_name\":",
			      (unsigned int)cap_id,
			      (unsigned int)alims[i].app_id,
			      (unsigned int)cid);
		zc_buf_json_str(jb, zc_oaf_cat_name(cid));
		zc_buf_puts(jb, ",\"app_name\":");
		zc_buf_json_str(jb, app_n);
		zc_buf_puts(jb, ",\"label\":");
		zc_buf_json_str(jb, full_n[0] ? full_n : app_n);
		zc_buf_puts(jb, ",\"mac\":");
		zc_buf_json_str(jb, mac_s);
		zc_buf_printf(jb, ",\"up_kbps\":%u,\"down_kbps\":%u,\"flows\":%u}",
			      alims[i].up_kbps, alims[i].down_kbps,
			      (unsigned int)bound_flows);
	}
	zc_buf_puts(jb, "]");
	if (loaded)
		zc_uci_free(&local_doc);
}

static int cmd_status_json(void)
{
	const uint32_t wl_cap = 128U;
	const uint32_t fcap_cap = 256U;
	const uint32_t cli_cap = 128U;
	const uint32_t port_cap = 256U;
	struct zte_npu_qos_status *qst = calloc(1, sizeof(*qst));
	struct zte_npu_sqm_snap_req *snap = calloc(1, sizeof(*snap));
	struct zte_npu_clients_resp *cl_resp = calloc(1, sizeof(*cl_resp));
	struct zte_npu_sqm_wl_entry *wls = calloc(wl_cap, sizeof(*wls));
	struct zte_npu_sqm_app_hit *hits = calloc(ZTE_NPU_SQM_MAX_APPHIT_BATCH, sizeof(*hits));
	struct zte_npu_sqm_flow_cap_entry *fcaps = calloc(fcap_cap, sizeof(*fcaps));
	struct zte_npu_sqm_client_entry *cls = calloc(cli_cap, sizeof(*cls));
	struct zte_npu_sqm_port_entry *pts = calloc(port_cap, sizeof(*pts));

	if (!qst || !snap || !cl_resp || !wls || !hits || !fcaps || !cls || !pts) {
		free(qst); free(snap); free(cl_resp); free(wls);
		free(hits); free(fcaps); free(cls); free(pts);
		return 1;
	}

	int fd = zc_npu_ctl_open(false);
	bool avail = false;
	if (fd >= 0) {
		qst->version = ZTE_NPU_CTL_VERSION;
		if (zc_npu_ctl_ioctl(fd, ZTE_NPU_CTL_IOC_GET_QOS_STATUS, qst) == 0)
			avail = true;

		snap->version = ZTE_NPU_CTL_VERSION;
		snap->max_whitelist = wl_cap;
		snap->whitelist_ptr = (uint64_t)(uintptr_t)wls;
		snap->max_app_hits = ZTE_NPU_SQM_MAX_APPHIT_BATCH;
		snap->app_hits_ptr = (uint64_t)(uintptr_t)hits;
		snap->max_flow_caps = fcap_cap;
		snap->flow_caps_ptr = (uint64_t)(uintptr_t)fcaps;
		snap->max_clients = cli_cap;
		snap->clients_ptr = (uint64_t)(uintptr_t)cls;
		snap->max_ports = port_cap;
		snap->ports_ptr = (uint64_t)(uintptr_t)pts;
		(void)zc_npu_ctl_ioctl(fd, ZTE_NPU_CTL_IOC_SQM_SNAP, snap);

		cl_resp->version = ZTE_NPU_CTL_VERSION;
		(void)zc_npu_ctl_ioctl(fd, ZTE_NPU_CTL_IOC_GET_CLIENTS, cl_resp);
		if (fd < 999)
			close(fd);
	}

	struct zc_oaf_catalog app_cat;
	(void)zc_oaf_catalog_load_tmpfs(&app_cat);

	struct zc_uci_doc uci_doc;
	uint32_t weights[8];
	bool strict_q0 = false;
	memcpy(weights, g_default_weights, sizeof(weights));
	if (zc_uci_load(SQM_UCI_PATH, &uci_doc) == 0) {
		const struct zc_uci_sec *wan_sec = zc_uci_find_named(&uci_doc, "wan", "wan");
		if (wan_sec) {
			(void)parse_weights_str(zc_uci_get(wan_sec, "wan_weights", NULL), weights);
			strict_q0 = zc_uci_get_bool(wan_sec, "strict_q0", false);
		}
		zc_uci_free(&uci_doc);
	}

	char wan_phys[16] = "";
	if (snap->wan_dev[0] && strcmp(snap->wan_dev, "auto") != 0 &&
	    strncmp(snap->wan_dev, "pppoe-", 6) != 0) {
		snprintf(wan_phys, sizeof(wan_phys), "%.15s", snap->wan_dev);
		char *dot = strchr(wan_phys, '.');
		if (dot)
			*dot = '\0';
	}
	if (!wan_phys[0]) {
		for (uint32_t i = 0; i < qst->shaper_count && i < ZTE_NPU_QOS_MAX_SHAPERS; i++) {
			if (qst->shapers[i].queue >= 8U &&
			    strncmp(qst->shapers[i].ifname, "lan", 3) != 0 &&
			    qst->shapers[i].ifname[0]) {
				snprintf(wan_phys, sizeof(wan_phys), "%.15s", qst->shapers[i].ifname);
				break;
			}
		}
	}
	if (!wan_phys[0]) {
		struct zte_npu_wan_ports_req wreq;
		zc_collect_wan_phys_ports(&wreq);
		if (wreq.count > 0 && zc_valid_ifname(wreq.ifnames[0]))
			snprintf(wan_phys, sizeof(wan_phys), "%.15s", wreq.ifnames[0]);
	}

	if (qst->sched_count > 0) {
		const struct zte_npu_qos_sched_entry *sc = &qst->scheds[0];
		for (uint32_t i = 0; i < qst->sched_count && i < ZTE_NPU_QOS_MAX_SCHEDS; i++) {
			if ((wan_phys[0] && strcmp(qst->scheds[i].ifname, wan_phys) == 0) ||
			    (snap->wan_dev[0] && strncmp(qst->scheds[i].ifname, snap->wan_dev, 3) == 0)) {
				sc = &qst->scheds[i];
				break;
			}
		}
		for (int q = 0; q < 8; q++) {
			if (sc->weights[q] > 0)
				weights[q] = sc->weights[q];
		}
		strict_q0 = (sc->strict_queue == 0U);
	}

	uint32_t custom_lines = count_custom_oaf_lines(ZTE_CUSTOM_OAF_DEFAULT_PATH);
	struct rule_hit rhits[64];
	size_t n_rhits = collect_nft_rule_hits(rhits, 64);

	bool ar_run = false, ar_seddr = false;
	char ar_state[32] = "idle";
	uint32_t ar_load = 0, ar_ul_load = 0, ar_dl_load = 0;
	uint32_t ar_ach = 0, ar_ul = 0, ar_dl = 0, ar_uq = 0, ar_dq = 0;
	double ar_rtt = 0.0, ar_base = 0.0, ar_delta = 0.0;
	{
		char rel[384], aline[384];
		FILE *af = fopen(zc_rel_path(AUTORATE_STATE_PATH, rel, sizeof(rel)), "r");
		if (af) {
			if (fgets(aline, sizeof(aline), af)) {
				char *save = NULL;
				for (char *tok = strtok_r(aline, " \t\r\n", &save); tok;
				     tok = strtok_r(NULL, " \t\r\n", &save)) {
					char *eq = strchr(tok, '=');
					if (!eq)
						continue;
					*eq++ = '\0';
					if (!strcmp(tok, "running"))
						ar_run = (atoi(eq) != 0);
					else if (!strcmp(tok, "state"))
						snprintf(ar_state, sizeof(ar_state), "%s", eq);
					else if (!strcmp(tok, "load_pct"))
						ar_load = (uint32_t)strtoul(eq, NULL, 10);
					else if (!strcmp(tok, "ul_load_pct"))
						ar_ul_load = (uint32_t)strtoul(eq, NULL, 10);
					else if (!strcmp(tok, "dl_load_pct"))
						ar_dl_load = (uint32_t)strtoul(eq, NULL, 10);
					else if (!strcmp(tok, "ach_kbps"))
						ar_ach = (uint32_t)strtoul(eq, NULL, 10);
					else if (!strcmp(tok, "ul_kbps"))
						ar_ul = (uint32_t)strtoul(eq, NULL, 10);
					else if (!strcmp(tok, "dl_kbps"))
						ar_dl = (uint32_t)strtoul(eq, NULL, 10);
					else if (!strcmp(tok, "rtt_ms"))
						ar_rtt = strtod(eq, NULL);
					else if (!strcmp(tok, "base_ms"))
						ar_base = strtod(eq, NULL);
					else if (!strcmp(tok, "delta_ms"))
						ar_delta = strtod(eq, NULL);
					else if (!strcmp(tok, "ul_qlen"))
						ar_uq = (uint32_t)strtoul(eq, NULL, 10);
					else if (!strcmp(tok, "dl_qlen"))
						ar_dq = (uint32_t)strtoul(eq, NULL, 10);
					else if (!strcmp(tok, "seddr"))
						ar_seddr = (atoi(eq) != 0);
				}
			}
			fclose(af);
		}
	}

	uint32_t cap_max = snap->cap_buckets_max ? snap->cap_buckets_max :
			   (qst->plcr_buckets ? qst->plcr_buckets : 2028U);

	struct zc_buf jb;
	zc_buf_init(&jb, 8192);
	zc_buf_printf(&jb, "{\"available\":%s,\"experimental_sqm\":\"%s\",\"config\":{",
		      avail ? "true" : "false",
		      (qst->flags & ZTE_NPU_QOS_F_SQM_ENABLED) ? "Y" : "N");
	zc_buf_printf(&jb,
		      "\"enabled\":%u,\"sensitivity\":%u,\"obs_pkts\":%u,"
		      "\"fanout_thresh\":%u,\"ds_bt_mode\":%u,\"ds_bt_active\":%u,"
		      "\"hi_prio_level\":%u,\"custom_rules\":%u,"
		      "\"ds_bt_rate_kbps\":%llu,\"ds_bulk_rate_kbps\":%llu,"
		      "\"elephant_mb\":%llu,\"port_ttl\":%u,\"p2p_ttl\":%u,"
		      "\"trust_dscp\":%u,\"wash_dscp_up\":%u,\"wash_dscp_down\":%u,"
		      "\"udp_game_max_pps\":%u,\"ack_demote_ratio\":%u,"
		      "\"domain_rules\":%u,\"sig_rules\":%u,\"custom_oaf_lines\":%u,"
		      "\"wan_dev\":",
		      (unsigned int)snap->enabled,
		      (unsigned int)snap->sensitivity,
		      (unsigned int)snap->obs_pkts,
		      (unsigned int)snap->fanout_thresh,
		      (unsigned int)snap->ds_bt_mode,
		      (unsigned int)snap->ds_bt_active,
		      (unsigned int)snap->hi_prio_level,
		      (unsigned int)snap->custom_rules,
		      (unsigned long long)snap->ds_bt_rate_kbps,
		      (unsigned long long)snap->ds_bulk_rate_kbps,
		      (unsigned long long)snap->elephant_mb,
		      (unsigned int)snap->port_ttl,
		      (unsigned int)snap->p2p_ttl,
		      (unsigned int)snap->trust_dscp,
		      (unsigned int)snap->wash_dscp_up,
		      (unsigned int)snap->wash_dscp_down,
		      (unsigned int)snap->udp_game_max_pps,
		      (unsigned int)snap->ack_demote_ratio,
		      (unsigned int)snap->domain_rules,
		      (unsigned int)snap->sig_rules,
		      (unsigned int)custom_lines);
	zc_buf_json_str(&jb, snap->wan_dev[0] ? snap->wan_dev : "auto");
	zc_buf_puts(&jb, ",\"wan_phys\":");
	zc_buf_json_str(&jb, wan_phys);
	zc_buf_printf(&jb,
		      ",\"active_probes\":%d,\"probes_max\":%u,"
		      "\"whitelist_count\":%u,\"learned_ports\":%u,"
		      "\"active_p2p_clients\":%u,\"policy_gen\":%u,"
		      "\"flow_caps\":%u,\"cap_buckets\":%u,\"cap_buckets_max\":%u,"
		      "\"seddr_mb\":%u,\"port_hw_hits\":%llu,\"strict_q0\":%s},",
		      (int)snap->active_probes,
		      (unsigned int)(snap->probes_max ? snap->probes_max : 512U),
		      (unsigned int)snap->whitelist_count,
		      (unsigned int)snap->learned_ports,
		      (unsigned int)snap->active_p2p_clients,
		      (unsigned int)snap->policy_gen,
		      (unsigned int)snap->flow_caps,
		      (unsigned int)snap->cap_buckets,
		      (unsigned int)cap_max,
		      (unsigned int)(snap->seddr_mb ? snap->seddr_mb : qst->seddr_mb),
		      (unsigned long long)snap->port_hw_hits,
		      strict_q0 ? "true" : "false");

	zc_buf_puts(&jb, "\"counters\":{");
	for (int i = 0; i < 16; i++) {
		if (i > 0)
			zc_buf_puts(&jb, ",");
		zc_buf_printf(&jb, "\"%s\":%llu",
			      g_counter_keys[i],
			      (unsigned long long)snap->counters[i]);
	}
	zc_buf_puts(&jb, "},\"autorate\":{\"running\":");
	zc_buf_puts(&jb, ar_run ? "true" : "false");
	zc_buf_puts(&jb, ",\"state\":");
	zc_buf_json_str(&jb, ar_state);
	zc_buf_printf(&jb,
		      ",\"load_pct\":%u,\"ul_load_pct\":%u,\"dl_load_pct\":%u,"
		      "\"ach_kbps\":%u,\"ul_kbps\":%u,\"dl_kbps\":%u,"
		      "\"rtt_ms\":%.1f,\"base_ms\":%.1f,\"delta_ms\":%.1f,"
		      "\"ul_qlen\":%u,\"dl_qlen\":%u,\"seddr\":%s},",
		      ar_load, ar_ul_load, ar_dl_load,
		      ar_ach, ar_ul, ar_dl,
		      ar_rtt, ar_base, ar_delta,
		      ar_uq, ar_dq, ar_seddr ? "true" : "false");

	zc_buf_puts(&jb, "\"queues\":[");
	for (int q = 0; q < 8; q++) {
		if (q > 0)
			zc_buf_puts(&jb, ",");
		zc_buf_printf(&jb,
			      "{\"id\":%d,\"weight\":%u,\"flows\":%d,"
			      "\"pkts\":%llu,\"bytes\":%llu}",
			      q, (unsigned int)weights[q],
			      (int)snap->queues[q].flows,
			      (unsigned long long)snap->queues[q].pkts,
			      (unsigned long long)snap->queues[q].bytes);
	}
	zc_buf_puts(&jb, "],\"shapers\":[");
	for (uint32_t i = 0; i < qst->shaper_count && i < ZTE_NPU_QOS_MAX_SHAPERS; i++) {
		const struct zte_npu_qos_shaper_entry *sh = &qst->shapers[i];
		if (i > 0)
			zc_buf_puts(&jb, ",");
		zc_buf_puts(&jb, "{\"iface\":");
		zc_buf_json_str(&jb, sh->ifname);
		if (sh->queue >= 8U)
			zc_buf_puts(&jb, ",\"queue\":\"port\"");
		else
			zc_buf_printf(&jb, ",\"queue\":%u", (unsigned int)sh->queue);
		zc_buf_printf(&jb, ",\"rate_kbps\":%u,\"cap_raw\":%u}",
			      (unsigned int)sh->rate_kbps,
			      (unsigned int)sh->cap_raw);
	}
	zc_buf_puts(&jb, "],\"clients\":[");
	for (uint32_t i = 0; i < snap->out_clients && i < cli_cap; i++) {
		char ip_s[64];
		format_family_addr(cls[i].family, cls[i].addr, ip_s, sizeof(ip_s));
		if (i > 0)
			zc_buf_puts(&jb, ",");
		zc_buf_puts(&jb, "{\"ip\":");
		zc_buf_json_str(&jb, ip_s);
		zc_buf_printf(&jb, ",\"active\":%s,\"reason\":",
			      cls[i].active ? "true" : "false");
		zc_buf_json_str(&jb, learn_reason_str(cls[i].reason));
		zc_buf_printf(&jb, ",\"fanout\":%u,\"bt_hits\":%u,\"ttl_s\":%u}",
			      (unsigned int)cls[i].fanout,
			      (unsigned int)cls[i].bt_hits,
			      (unsigned int)cls[i].ttl_s);
	}
	zc_buf_puts(&jb, "],\"ports\":[");
	for (uint32_t i = 0; i < snap->out_ports && i < port_cap; i++) {
		char ip_s[64];
		format_family_addr(pts[i].family, pts[i].addr, ip_s, sizeof(ip_s));
		if (i > 0)
			zc_buf_puts(&jb, ",");
		zc_buf_puts(&jb, "{\"ip\":");
		zc_buf_json_str(&jb, ip_s);
		zc_buf_printf(&jb, ",\"port\":%u,\"source\":", (unsigned int)pts[i].port);
		zc_buf_json_str(&jb, learn_reason_str(pts[i].source));
		zc_buf_printf(&jb, ",\"hits\":%u,\"ttl_s\":%u}",
			      (unsigned int)pts[i].hits,
			      (unsigned int)pts[i].ttl_s);
	}
	zc_buf_puts(&jb, "],\"whitelist\":[");
	for (uint32_t i = 0; i < snap->out_whitelist && i < wl_cap; i++) {
		char ip_s[64], cidr_s[80];
		format_family_addr(wls[i].family, wls[i].addr, ip_s, sizeof(ip_s));
		snprintf(cidr_s, sizeof(cidr_s), "%s/%u", ip_s, (unsigned int)wls[i].prefixlen);
		if (i > 0)
			zc_buf_puts(&jb, ",");
		zc_buf_json_str(&jb, cidr_s);
	}
	zc_buf_puts(&jb, "],\"flow_caps\":");
	append_flow_caps_json(&jb, &app_cat, fcaps, snap->out_flow_caps);
	zc_buf_puts(&jb, ",\"app_limits\":");
	append_app_limits_json(&jb, &app_cat, NULL, fcaps, snap->out_flow_caps);
	zc_buf_puts(&jb, ",\"host_limits\":");
	append_host_limits_json(&jb, cl_resp);
	zc_buf_puts(&jb, ",\"app_hits\":[");
	for (uint32_t i = 0; i < snap->out_app_hits && i < ZTE_NPU_SQM_MAX_APPHIT_BATCH; i++) {
		uint8_t q_val = hits[i].queue & 0x07U;
		uint8_t cat_id = 0;
		bool cat_cust = false;
		char app_n[64], full_n[96];

		zc_oaf_resolve_label(&app_cat, hits[i].app_id, 0, hits[i].name,
				     &cat_id, &cat_cust,
				     app_n, sizeof(app_n),
				     full_n, sizeof(full_n));
		if (i > 0)
			zc_buf_puts(&jb, ",");
		const char *kstr = (hits[i].kind == 2U) ? "hw_dpi" :
				   (hits[i].kind == 1U) ? "sig" : "sni";
		zc_buf_printf(&jb, "{\"kind\":\"%s\",\"app_id\":%u,\"cat_id\":%u,\"custom\":false,\"name\":",
			      kstr, (unsigned int)hits[i].app_id,
			      (unsigned int)cat_id);
		zc_buf_json_str(&jb, full_n);
		zc_buf_printf(&jb, ",\"queue\":%u,\"hits\":%u}",
			      (unsigned int)q_val,
			      (unsigned int)hits[i].hits);
	}
	zc_buf_puts(&jb, "],\"rule_hits\":[");
	for (size_t i = 0; i < n_rhits; i++) {
		if (i > 0)
			zc_buf_puts(&jb, ",");
		zc_buf_puts(&jb, "{\"name\":");
		zc_buf_json_str(&jb, rhits[i].name);
		zc_buf_printf(&jb, ",\"pkts\":%llu,\"bytes\":%llu}",
			      (unsigned long long)rhits[i].pkts,
			      (unsigned long long)rhits[i].bytes);
	}
	zc_buf_puts(&jb, "]}\n");

	if (!jb.oom && jb.data)
		fputs(jb.data, stdout);

	zc_oaf_catalog_free(&app_cat);
	zc_buf_free(&jb);
	free(qst); free(snap); free(cl_resp); free(wls);
	free(hits); free(fcaps); free(cls); free(pts);
	return 0;
}

/* --- Per-MAC Client Behavior, Low-Wear Daily History & Time-Policy Snapshot (0x09) --- */
struct hist_host_ctx {
	const struct lease_entry *leases;
	size_t nlease;
	const struct zc_uci_doc *doc;
};

static void hist_lookup_hostname(const uint8_t mac[6], char *out,
				 size_t out_sz, void *vctx)
{
	const struct hist_host_ctx *ctx = (const struct hist_host_ctx *)vctx;
	char mac_s[20];

	if (!out || out_sz == 0)
		return;
	out[0] = '\0';
	if (!ctx)
		return;

	for (size_t l = 0; l < ctx->nlease; l++) {
		if (memcmp(ctx->leases[l].mac, mac, 6) == 0 &&
		    ctx->leases[l].hostname[0]) {
			snprintf(out, out_sz, "%.*s", (int)(out_sz - 1U),
				 ctx->leases[l].hostname);
			return;
		}
	}
	if (ctx->doc) {
		format_mac_str(mac, mac_s);
		for (const struct zc_uci_sec *s = ctx->doc->secs; s; s = s->next) {
			if (strcmp(s->type, "mac_policy") != 0)
				continue;
			if (!strcasecmp(zc_uci_get(s, "mac", ""), mac_s)) {
				const char *nm = zc_uci_get(s, "name", "");
				if (nm && *nm)
					snprintf(out, out_sz, "%.*s",
						 (int)(out_sz - 1U), nm);
				return;
			}
		}
	}
}

static const char *mac_pol_state_str(uint8_t s)
{
	switch (s) {
	case 1: return "block";
	case 2: return "low";
	case 3: return "vip";
	case 4: return "queue";
	default: return "none";
	}
}

static const char *audit_event_str(uint8_t ev)
{
	switch (ev) {
	case 1: return "app_block";
	case 2: return "app_limit";
	case 3: return "quota_hit";
	case 4: return "doh_guard";
	case 5: return "pcdn_alert";
	default: return "policy_hit";
	}
}

static int cmd_hist_flush(bool force, bool emit_json, bool if_active)
{
	struct zte_npu_sqm_mac_snap_req mreq;
	struct zte_npu_sqm_mac_rec *macs = calloc(SQM_HIST_MAX_MACS, sizeof(*macs));
	struct lease_entry *leases = calloc(128, sizeof(*leases));
	if (!macs || !leases) {
		free(macs);
		free(leases);
		return 1;
	}

	struct zc_uci_doc doc;
	bool have_uci = (zc_uci_load(SQM_UCI_PATH, &doc) == 0);
	size_t nlease = load_dhcp_leases(leases, 128);
	struct hist_host_ctx hctx = {
		.leases = leases,
		.nlease = nlease,
		.doc = have_uci ? &doc : NULL,
	};

	bool wrote = false;
	int rc = 0;
	int ltok = sqm_hist_lock_acquire();
	if (ltok < 0) {
		rc = ltok;
	} else {
		char rel_hf[384];
		if (if_active &&
		    access(zc_rel_path(SQM_HIST_FLAG_PATH, rel_hf, sizeof(rel_hf)), F_OK) != 0) {
			rc = 0;
		} else {
			memset(&mreq, 0, sizeof(mreq));
			mreq.version = ZTE_NPU_CTL_VERSION;
			mreq.max_macs = SQM_HIST_MAX_MACS;
			mreq.macs_ptr = (uint64_t)(uintptr_t)macs;

			uint32_t live_cnt = 0U;
			if (zc_npu_ctl_call(ZTE_NPU_CTL_IOC_SQM_MAC_SNAP, &mreq, false) == 0) {
				live_cnt = mreq.out_macs <= SQM_HIST_MAX_MACS ?
					   mreq.out_macs : SQM_HIST_MAX_MACS;
			}
			rc = sqm_hist_flush_live(macs, live_cnt, have_uci ? &doc : NULL,
						 hist_lookup_hostname, &hctx, force, &wrote);
		}
		sqm_hist_lock_release(ltok);
	}
	if (emit_json)
		printf("{\"ok\":%s,\"flushed\":%s}\n",
		       rc == 0 ? "true" : "false",
		       wrote ? "true" : "false");

	if (have_uci)
		zc_uci_free(&doc);
	free(leases);
	free(macs);
	return rc == 0 ? 0 : 1;
}

static int cmd_hist_clear(int argc, char **argv)
{
	uint32_t start_ymd = 0U, end_ymd = 0U;

	if (argc < 3) {
		fprintf(stderr, "Usage: sqm-npu-ctl hist-clear <all|before YYYY-MM-DD|YYYY-MM-DD [YYYY-MM-DD]>\n");
		return 2;
	}
	if (!strcmp(argv[2], "all")) {
		start_ymd = 20000101U;
		end_ymd = 20991231U;
	} else if (!strcmp(argv[2], "before") && argc >= 4) {
		uint32_t cutoff_ymd = 0U;
		if (!sqm_hist_parse_ymd(argv[3], &cutoff_ymd)) {
			fprintf(stderr, "sqm-npu-ctl: invalid date '%s' (expected YYYY-MM-DD)\n", argv[3]);
			return 2;
		}
		end_ymd = sqm_hist_prev_ymd(cutoff_ymd);
		if (end_ymd < 20000101U) {
			printf("{\"deleted_files\":0,\"freed_bytes\":0,\"cleared_live\":false}\n");
			return 0;
		}
		start_ymd = 20000101U;
	} else {
		if (!sqm_hist_parse_ymd(argv[2], &start_ymd)) {
			fprintf(stderr, "sqm-npu-ctl: invalid start date '%s' (expected YYYY-MM-DD)\n", argv[2]);
			return 2;
		}
		if (argc >= 4) {
			if (!sqm_hist_parse_ymd(argv[3], &end_ymd)) {
				fprintf(stderr, "sqm-npu-ctl: invalid end date '%s' (expected YYYY-MM-DD)\n", argv[3]);
				return 2;
			}
		} else {
			end_ymd = start_ymd;
		}
	}

	uint32_t del_cnt = 0U;
	uint64_t freed = 0ULL;
	bool incl_today = false;
	(void)sqm_hist_clear_range(start_ymd, end_ymd, &del_cnt, &freed, &incl_today);
	if (incl_today)
		(void)zc_npu_sqm_cmd("mac-stats clear all\n", 20U);

	printf("{\"deleted_files\":%u,\"freed_bytes\":%llu,\"cleared_live\":%s}\n",
	       (unsigned int)del_cnt,
	       (unsigned long long)freed,
	       incl_today ? "true" : "false");
	return 0;
}

static int cmd_mac_clear(int argc, char **argv)
{
	const char *target = (argc >= 3) ? argv[2] : "all";
	uint8_t mac[6];
	bool is_all = (strcmp(target, "all") == 0);
	char mac_norm[20];

	if (!is_all) {
		if (!zc_valid_token_no_ctrl(target, 24U) || !parse_mac_str(target, mac)) {
			fprintf(stderr, "sqm-npu-ctl: invalid mac-clear target '%s'\n", target);
			return 1;
		}
		format_mac_str(mac, mac_norm);
		target = mac_norm;
	}

	char cmd[96];
	int n = snprintf(cmd, sizeof(cmd), "mac-stats clear %s\n", target);
	if (n < 0 || (size_t)n >= sizeof(cmd))
		return 1;
	int rc = zc_npu_sqm_cmd(cmd, (size_t)n);
	if (rc < 0)
		return 1;

	if (is_all) {
		uint32_t today = sqm_hist_today_ymd(NULL);
		if (today >= 20240101U)
			(void)sqm_hist_clear_range(today, today, NULL, NULL, NULL);
		else {
			char base_rel[384];
			(void)unlink(zc_rel_path(SQM_HIST_BASE_PATH, base_rel, sizeof(base_rel)));
		}
	} else {
		(void)sqm_hist_clear_today_mac(mac);
	}
	return 0;
}

void zc_sqm_append_mac_apps_cat_json(const struct zc_oaf_catalog *app_cat,
				     const struct sqm_hist_mac *mr,
				     struct zc_buf *jb)
{
	uint64_t cat_bytes[13] = { 0 };
	uint32_t cat_sec[13] = { 0 };
	uint32_t cat_apps[13] = { 0 };
	uint64_t accounted_app_bytes = 0;
	uint32_t app_emitted = 0;

	zc_buf_puts(jb, ",\"apps\":[");
	for (unsigned int a = 0; a < ZTE_NPU_SQM_MAC_TOP_APPS; a++) {
		const struct zte_npu_sqm_mac_app *ap = &mr->apps[a];
		if (ap->bytes == 0ULL && ap->hits == 0U)
			continue;

		uint8_t cid = 0;
		bool is_cust = false;
		char app_n[64], full_n[96];

		if (ap->app_id == 0U && ap->cat_id == 0U) {
			cid = 0U;
			snprintf(app_n, sizeof(app_n), "未归类流量");
			snprintf(full_n, sizeof(full_n), "%s · %s",
				 zc_oaf_cat_name(0U), app_n);
		} else {
			zc_oaf_resolve_label(app_cat, ap->app_id, ap->cat_id, NULL,
					     &cid, &is_cust,
					     app_n, sizeof(app_n),
					     full_n, sizeof(full_n));
			if (ap->cat_id == 0U && ap->app_id >= 50000U) {
				cid = 0U;
				snprintf(app_n, sizeof(app_n), "扩展应用#%u",
					 (unsigned int)ap->app_id);
				snprintf(full_n, sizeof(full_n), "%s · %s",
					 zc_oaf_cat_name(0U), app_n);
			}
		}
		uint32_t asec = ap->active_sec;
		if (asec == 0U && ap->bytes > 0ULL)
			asec = 1U;
		if (cid <= 12U) {
			cat_bytes[cid] += ap->bytes;
			cat_sec[cid] += asec;
			cat_apps[cid]++;
		}
		accounted_app_bytes += ap->bytes;

		if (app_emitted++)
			zc_buf_puts(jb, ",");
		zc_buf_printf(jb,
			      "{\"app_id\":%u,\"cat_id\":%u,\"cat_name\":",
			      (unsigned int)ap->app_id, (unsigned int)cid);
		zc_buf_json_str(jb, zc_oaf_cat_name(cid));
		zc_buf_puts(jb, ",\"app_name\":");
		zc_buf_json_str(jb, app_n);
		zc_buf_puts(jb, ",\"label\":");
		zc_buf_json_str(jb, full_n);
		zc_buf_printf(jb,
			      ",\"custom\":false,\"queue\":%u,\"hits\":%u,"
			      "\"active_sec\":%u,\"bytes\":%llu}",
			      (unsigned int)(ap->queue & 7U),
			      (unsigned int)ap->hits,
			      (unsigned int)asec,
			      (unsigned long long)ap->bytes);
	}

	uint64_t total_b = mr->rx_bytes + mr->tx_bytes;
	if (total_b > accounted_app_bytes) {
		uint64_t rem_b = total_b - accounted_app_bytes;
		cat_bytes[0] += rem_b;
		cat_apps[0]++;
		if (app_emitted++)
			zc_buf_puts(jb, ",");
		zc_buf_printf(jb,
			      "{\"app_id\":0,\"cat_id\":0,\"cat_name\":\"其他流量\","
			      "\"app_name\":\"未归类流量\",\"label\":\"其他流量 · 未归类流量\","
			      "\"custom\":false,\"queue\":4,\"hits\":1,\"active_sec\":0,\"bytes\":%llu}",
			      (unsigned long long)rem_b);
	}

	zc_buf_puts(jb, "],\"cat_summary\":[");
	uint32_t cat_emitted = 0;
	for (uint8_t c = 0U; c <= 12U; c++) {
		if (cat_bytes[c] == 0ULL)
			continue;
		if (cat_emitted++)
			zc_buf_puts(jb, ",");
		zc_buf_printf(jb, "{\"cat_id\":%u,\"name\":", (unsigned int)c);
		zc_buf_json_str(jb, zc_oaf_cat_name(c));
		zc_buf_printf(jb, ",\"active_sec\":%u,\"app_count\":%u,\"bytes\":%llu}",
			      (unsigned int)cat_sec[c],
			      (unsigned int)cat_apps[c],
			      (unsigned long long)cat_bytes[c]);
	}
	zc_buf_puts(jb, "]");
}

static int cmd_mac_snap_json(int argc, char **argv)
{
	uint32_t start_ymd = 0U, end_ymd = 0U;
	if (argc >= 3 && argv[2][0]) {
		if (!sqm_hist_parse_ymd(argv[2], &start_ymd)) {
			fprintf(stderr, "sqm-npu-ctl: invalid start date '%s'\n", argv[2]);
			return 2;
		}
	}
	if (argc >= 4 && argv[3][0]) {
		if (!sqm_hist_parse_ymd(argv[3], &end_ymd)) {
			fprintf(stderr, "sqm-npu-ctl: invalid end date '%s'\n", argv[3]);
			return 2;
		}
	}

	struct zte_npu_sqm_mac_snap_req mreq;
	struct zte_npu_sqm_mac_rec *macs = calloc(SQM_HIST_MAX_MACS, sizeof(*macs));
	struct zte_npu_sqm_mac_rule_rec *rules = calloc(ZTE_NPU_SQM_MAX_MPOL_BATCH, sizeof(*rules));
	struct zte_npu_sqm_audit_rec *audits = calloc(ZTE_NPU_SQM_MAX_AUDIT_BATCH, sizeof(*audits));
	struct zte_npu_sqm_snap_req *fsnap = calloc(1, sizeof(*fsnap));
	struct zte_npu_sqm_flow_cap_entry *fcaps = calloc(256U, sizeof(*fcaps));
	struct sqm_hist_table *htbl = calloc(1, sizeof(*htbl));
	struct sqm_hist_meta *hmeta = calloc(1, sizeof(*hmeta));
	struct lease_entry *leases = calloc(128, sizeof(*leases));
	struct arp_entry *arps = calloc(128, sizeof(*arps));

	if (!macs || !rules || !audits || !fsnap || !fcaps ||
	    !htbl || !hmeta || !leases || !arps) {
		free(macs); free(rules); free(audits); free(fsnap); free(fcaps);
		free(htbl); free(hmeta); free(leases); free(arps);
		return 1;
	}

	memset(&mreq, 0, sizeof(mreq));
	mreq.version = ZTE_NPU_CTL_VERSION;
	mreq.max_macs = SQM_HIST_MAX_MACS;
	mreq.macs_ptr = (uint64_t)(uintptr_t)macs;
	mreq.max_rules = ZTE_NPU_SQM_MAX_MPOL_BATCH;
	mreq.rules_ptr = (uint64_t)(uintptr_t)rules;
	mreq.max_audits = ZTE_NPU_SQM_MAX_AUDIT_BATCH;
	mreq.audits_ptr = (uint64_t)(uintptr_t)audits;

	fsnap->version = ZTE_NPU_CTL_VERSION;
	fsnap->max_flow_caps = 256U;
	fsnap->flow_caps_ptr = (uint64_t)(uintptr_t)fcaps;
	(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_SQM_SNAP, fsnap, false);

	bool ok = (zc_npu_ctl_call(ZTE_NPU_CTL_IOC_SQM_MAC_SNAP, &mreq, false) == 0);
	if (!ok) {
		struct tm lt;
		mreq.tz_offset_min = local_tz_offset_minutes(&lt);
		mreq.cur_wday = (uint16_t)lt.tm_wday;
		mreq.cur_min_of_day = (uint32_t)(lt.tm_hour * 60 + lt.tm_min);
		mreq.cur_slot = (uint16_t)(mreq.cur_min_of_day / 30U);
	}
	uint32_t live_cnt = (ok && mreq.out_macs <= SQM_HIST_MAX_MACS) ?
			    mreq.out_macs : (ok ? SQM_HIST_MAX_MACS : 0U);

	struct zc_uci_doc doc;
	bool have_uci = (zc_uci_load(SQM_UCI_PATH, &doc) == 0);
	(void)sqm_hist_query_range(macs, live_cnt, have_uci ? &doc : NULL,
				   start_ymd, end_ymd, htbl, hmeta);

	struct zc_oaf_catalog app_cat;
	(void)zc_oaf_catalog_load_tmpfs(&app_cat);

	size_t nlease = load_dhcp_leases(leases, 128);
	size_t narp = load_arp_table(arps, 128);

	struct zc_buf jb;
	zc_buf_init(&jb, 16384);
	zc_buf_printf(&jb,
		      "{\"available\":%s,\"tz_offset_min\":%d,\"cur_slot\":%u,"
		      "\"cur_wday\":%u,\"cur_min_of_day\":%u,\"categories\":[",
		      (ok || htbl->count > 0U) ? "true" : "false",
		      (int)mreq.tz_offset_min,
		      (unsigned int)mreq.cur_slot,
		      (unsigned int)mreq.cur_wday,
		      (unsigned int)mreq.cur_min_of_day);

	for (uint8_t c = 0U; c <= 12U; c++) {
		if (c > 0U)
			zc_buf_puts(&jb, ",");
		zc_buf_printf(&jb, "{\"id\":%u,\"name\":", (unsigned int)c);
		zc_buf_json_str(&jb, zc_oaf_cat_name(c));
		zc_buf_puts(&jb, "}");
	}

	zc_buf_puts(&jb, "],\"clients\":[");
	uint32_t mcnt = htbl->count <= SQM_HIST_MAX_MACS ? htbl->count : SQM_HIST_MAX_MACS;
	for (uint32_t i = 0; i < mcnt; i++) {
		const struct sqm_hist_mac *mr = &htbl->entries[i];
		char mac_s[20], ip_s[64] = "", host_s[64] = "";

		format_mac_str(mr->mac, mac_s);
		if (mr->ipv4_be != 0U)
			(void)inet_ntop(AF_INET, &mr->ipv4_be, ip_s, sizeof(ip_s));

		for (size_t l = 0; l < nlease; l++) {
			if (memcmp(leases[l].mac, mr->mac, 6) == 0) {
				if (!ip_s[0])
					snprintf(ip_s, sizeof(ip_s), "%s", leases[l].ip);
				if (leases[l].hostname[0])
					snprintf(host_s, sizeof(host_s), "%s", leases[l].hostname);
				break;
			}
		}
		if (!ip_s[0]) {
			for (size_t a = 0; a < narp; a++) {
				if (memcmp(arps[a].mac, mr->mac, 6) == 0) {
					snprintf(ip_s, sizeof(ip_s), "%s", arps[a].ip);
					break;
				}
			}
		}
		if (have_uci && !host_s[0]) {
			for (const struct zc_uci_sec *s = doc.secs; s; s = s->next) {
				if (strcmp(s->type, "mac_policy") != 0)
					continue;
				if (!strcasecmp(zc_uci_get(s, "mac", ""), mac_s)) {
					const char *nm = zc_uci_get(s, "name", "");
					if (nm && *nm)
						snprintf(host_s, sizeof(host_s), "%s", nm);
					break;
				}
			}
		}
		if (!host_s[0] && mr->hostname[0])
			snprintf(host_s, sizeof(host_s), "%s", mr->hostname);

		if (i > 0)
			zc_buf_puts(&jb, ",");
		zc_buf_puts(&jb, "{\"mac\":");
		zc_buf_json_str(&jb, mac_s);
		zc_buf_puts(&jb, ",\"ip\":");
		zc_buf_json_str(&jb, ip_s);
		zc_buf_puts(&jb, ",\"hostname\":");
		zc_buf_json_str(&jb, host_s);
		zc_buf_puts(&jb, ",\"policy\":");
		zc_buf_json_str(&jb, mac_pol_state_str(mr->policy_state));
		zc_buf_printf(&jb,
			      ",\"is_p2p\":%s,\"is_pcdn\":%s,\"quota_hit\":%s,\"idle_sec\":%u,"
			      "\"rx_bytes\":%llu,\"tx_bytes\":%llu,"
			      "\"rx_pkts\":%llu,\"tx_pkts\":%llu,\"slots\":[",
			      (mr->is_p2p & 1U) ? "true" : "false",
			      (mr->is_p2p & 2U) ? "true" : "false",
			      (mr->is_p2p & 4U) ? "true" : "false",
			      (unsigned int)mr->idle_sec,
			      (unsigned long long)mr->rx_bytes,
			      (unsigned long long)mr->tx_bytes,
			      (unsigned long long)mr->rx_pkts,
			      (unsigned long long)mr->tx_pkts);

		for (unsigned int sl = 0; sl < ZTE_NPU_SQM_MAC_SLOTS_48; sl++) {
			if (sl > 0)
				zc_buf_puts(&jb, ",");
			zc_buf_printf(&jb, "%llu",
				      (unsigned long long)mr->slot_bytes[sl]);
		}
		zc_buf_puts(&jb, "]");
		zc_sqm_append_mac_apps_cat_json(&app_cat, mr, &jb);
		zc_buf_puts(&jb, "}");
	}

	zc_buf_puts(&jb, "],\"rules\":[");
	struct parsed_mac_pol uci_pols[ZTE_NPU_SQM_MAX_MPOL_BATCH];
	size_t n_uci_pol = have_uci ? collect_uci_mac_policies(
		&doc, (int)mreq.cur_wday, (int)mreq.cur_min_of_day,
		uci_pols, ZTE_NPU_SQM_MAX_MPOL_BATCH) : 0U;
	uint32_t rcnt = mreq.out_rules <= ZTE_NPU_SQM_MAX_MPOL_BATCH ?
			mreq.out_rules : ZTE_NPU_SQM_MAX_MPOL_BATCH;
	for (uint32_t i = 0; i < rcnt; i++) {
		const struct zte_npu_sqm_mac_rule_rec *rr = &rules[i];
		char mac_s[20], st_s[8], en_s[8], rname[48] = "", rsec[40] = "";

		format_mac_str(rr->mac, mac_s);
		snprintf(st_s, sizeof(st_s), "%02u:%02u",
			 (unsigned int)(rr->start_min / 60U),
			 (unsigned int)(rr->start_min % 60U));
		snprintf(en_s, sizeof(en_s), "%02u:%02u",
			 (unsigned int)(rr->end_min / 60U),
			 (unsigned int)(rr->end_min % 60U));
		for (size_t u = 0; u < n_uci_pol; u++) {
			if (memcmp(uci_pols[u].mac, rr->mac, 6) == 0 &&
			    uci_pols[u].start_min == rr->start_min &&
			    uci_pols[u].end_min == rr->end_min &&
			    uci_pols[u].cat_mask == rr->cat_mask &&
			    uci_pols[u].app_ids[0] == rr->app_ids[0]) {
				snprintf(rname, sizeof(rname), "%s", uci_pols[u].name);
				snprintf(rsec, sizeof(rsec), "%s", uci_pols[u].sec_id);
				break;
			}
		}
		if (i > 0)
			zc_buf_puts(&jb, ",");
		zc_buf_puts(&jb, "{\"mac\":");
		zc_buf_json_str(&jb, mac_s);
		zc_buf_puts(&jb, ",\"uci_id\":");
		zc_buf_json_str(&jb, rsec);
		zc_buf_puts(&jb, ",\"name\":");
		zc_buf_json_str(&jb, rname);
		zc_buf_puts(&jb, ",\"mode\":");
		zc_buf_json_str(&jb, mac_pol_state_str(rr->action));
		zc_buf_printf(&jb, ",\"target_queue\":%u,\"days_mask\":%u,\"start\":",
			      (unsigned int)(rr->flags & 0x07U),
			      (unsigned int)rr->days_mask);
		zc_buf_json_str(&jb, st_s);
		zc_buf_puts(&jb, ",\"end\":");
		zc_buf_json_str(&jb, en_s);
		zc_buf_printf(&jb,
			      ",\"active\":%s,\"up_kbps\":%llu,\"down_kbps\":%llu,"
			      "\"cat_mask\":%u,\"cats\":[",
			      rr->active_now ? "true" : "false",
			      (unsigned long long)rr->up_kbps,
			      (unsigned long long)rr->down_kbps,
			      (unsigned int)rr->cat_mask);
		unsigned int ce = 0U;
		for (uint8_t c = 1U; c <= 12U; c++) {
			if (!(rr->cat_mask & (1U << c)))
				continue;
			if (ce++)
				zc_buf_puts(&jb, ",");
			zc_buf_printf(&jb, "{\"id\":%u,\"name\":", (unsigned int)c);
			zc_buf_json_str(&jb, zc_oaf_cat_name(c));
			zc_buf_puts(&jb, "}");
		}
		zc_buf_puts(&jb, "],\"apps\":[");
		unsigned int ae = 0U;
		for (size_t a = 0; a < ZTE_NPU_SQM_RULE_APPS_MAX && rr->app_ids[a] != 0U; a++) {
			uint8_t acid = 0U;
			bool acust = false;
			char anm[64], afull[96];
			zc_oaf_resolve_label(&app_cat, rr->app_ids[a], 0U, NULL,
					     &acid, &acust, anm, sizeof(anm),
					     afull, sizeof(afull));
			if (ae++)
				zc_buf_puts(&jb, ",");
			zc_buf_printf(&jb, "{\"id\":%u,\"cat_id\":%u,\"name\":",
				      (unsigned int)rr->app_ids[a], (unsigned int)acid);
			zc_buf_json_str(&jb, anm);
			zc_buf_puts(&jb, "}");
		}
		zc_buf_printf(&jb,
			      "],\"quota_min\":%u,\"quota_mb\":%u,"
			      "\"used_sec\":%u,\"used_mb\":%u,"
			      "\"quota_hit\":%s,\"quic_fallback\":%s,\"block_doh\":%s}",
			      (unsigned int)rr->quota_min,
			      (unsigned int)rr->quota_mb,
			      (unsigned int)rr->used_sec,
			      (unsigned int)rr->used_mb,
			      (rr->flags & 0x20U) ? "true" : "false",
			      (rr->flags & 0x08U) ? "true" : "false",
			      (rr->flags & 0x10U) ? "true" : "false");
	}
	zc_buf_puts(&jb, "],\"app_limits\":");
	append_app_limits_json(&jb, &app_cat, have_uci ? &doc : NULL,
			       fcaps, fsnap->out_flow_caps);
	zc_buf_puts(&jb, ",\"audit\":[");
	uint32_t acnt = mreq.out_audits <= ZTE_NPU_SQM_MAX_AUDIT_BATCH ?
			mreq.out_audits : ZTE_NPU_SQM_MAX_AUDIT_BATCH;
	for (uint32_t i = 0; i < acnt; i++) {
		const struct zte_npu_sqm_audit_rec *ar = &audits[i];
		char mac_s[20], host_s[64] = "", app_n[64] = "", full_n[96] = "";
		uint8_t acid = ar->cat_id;
		bool acust = false;

		format_mac_str(ar->mac, mac_s);
		for (size_t l = 0; l < nlease; l++) {
			if (memcmp(leases[l].mac, ar->mac, 6) == 0 && leases[l].hostname[0]) {
				snprintf(host_s, sizeof(host_s), "%s", leases[l].hostname);
				break;
			}
		}
		if (ar->app_id > 0U)
			zc_oaf_resolve_label(&app_cat, ar->app_id, acid, NULL,
					     &acid, &acust, app_n, sizeof(app_n),
					     full_n, sizeof(full_n));
		else if (acid <= 12U)
			snprintf(app_n, sizeof(app_n), "%s", zc_oaf_cat_name(acid));
		if (i > 0)
			zc_buf_puts(&jb, ",");
		zc_buf_printf(&jb, "{\"age_sec\":%u,\"mac\":", (unsigned int)ar->age_sec);
		zc_buf_json_str(&jb, mac_s);
		zc_buf_puts(&jb, ",\"hostname\":");
		zc_buf_json_str(&jb, host_s);
		zc_buf_puts(&jb, ",\"event\":");
		zc_buf_json_str(&jb, audit_event_str(ar->event));
		zc_buf_printf(&jb, ",\"cat_id\":%u,\"cat_name\":", (unsigned int)acid);
		zc_buf_json_str(&jb, zc_oaf_cat_name(acid));
		zc_buf_printf(&jb, ",\"app_id\":%u,\"app_name\":", (unsigned int)ar->app_id);
		zc_buf_json_str(&jb, app_n);
		zc_buf_printf(&jb, ",\"action_val\":%u,\"value\":%llu}",
			      (unsigned int)ar->action_val,
			      (unsigned long long)ar->bytes_or_lim);
	}
	zc_buf_puts(&jb, "],\"history\":{");
	char today_s[16], rstart_s[16], rend_s[16];
	sqm_hist_format_ymd(hmeta->today_ymd, today_s);
	sqm_hist_format_ymd(hmeta->range_start_ymd, rstart_s);
	sqm_hist_format_ymd(hmeta->range_end_ymd, rend_s);
	zc_buf_printf(&jb,
		      "\"enabled\":%s,\"flush_min\":%u,\"retain_days\":%u,\"today\":",
		      hmeta->enabled ? "true" : "false",
		      (unsigned int)hmeta->flush_min,
		      (unsigned int)hmeta->retain_days);
	zc_buf_json_str(&jb, today_s);
	zc_buf_puts(&jb, ",\"range_start\":");
	zc_buf_json_str(&jb, rstart_s);
	zc_buf_puts(&jb, ",\"range_end\":");
	zc_buf_json_str(&jb, rend_s);
	zc_buf_printf(&jb,
		      ",\"days_count\":%u,\"storage_bytes\":%llu,\"last_flush_ts\":%llu,"
		      "\"dates\":[",
		      (unsigned int)hmeta->days_count,
		      (unsigned long long)hmeta->storage_bytes,
		      (unsigned long long)hmeta->last_flush_ts);
	uint32_t dcnt = hmeta->days_count <= SQM_HIST_MAX_DAYS ?
			hmeta->days_count : SQM_HIST_MAX_DAYS;
	for (uint32_t i = 0; i < dcnt; i++) {
		char ds[16];
		sqm_hist_format_ymd(hmeta->dates[i], ds);
		if (i > 0)
			zc_buf_puts(&jb, ",");
		zc_buf_json_str(&jb, ds);
	}
	zc_buf_puts(&jb, "],\"daily\":[");
	uint32_t dscnt = hmeta->daily_count <= SQM_HIST_MAX_DAYS ?
			 hmeta->daily_count : SQM_HIST_MAX_DAYS;
	for (uint32_t i = 0; i < dscnt; i++) {
		char ds[16];
		sqm_hist_format_ymd(hmeta->daily[i].date_ymd, ds);
		if (i > 0)
			zc_buf_puts(&jb, ",");
		zc_buf_puts(&jb, "{\"date\":");
		zc_buf_json_str(&jb, ds);
		zc_buf_printf(&jb, ",\"rx_bytes\":%llu,\"tx_bytes\":%llu}",
			      (unsigned long long)hmeta->daily[i].rx_bytes,
			      (unsigned long long)hmeta->daily[i].tx_bytes);
	}
	zc_buf_puts(&jb, "]}}\n");

	if (!jb.oom && jb.data)
		fputs(jb.data, stdout);

	if (have_uci)
		zc_uci_free(&doc);
	zc_oaf_catalog_free(&app_cat);
	zc_buf_free(&jb);
	free(macs);
	free(rules);
	free(audits);
	free(fsnap);
	free(fcaps);
	free(htbl);
	free(hmeta);
	free(leases);
	free(arps);
	return 0;
}

/* --- Live Hardware Connections Join (ZCAM/DDR + Conntrack + Prev Deltas) --- */
static uint32_t ipv6_nppt_crc32(uint32_t crc, const uint8_t *data, size_t len)
{
	while (len--) {
		crc ^= (uint32_t)(*data++) << 24;
		for (int bit = 0; bit < 8; bit++)
			crc = (crc & 0x80000000U) ? ((crc << 1) ^ 0x04c11db7U) : (crc << 1);
	}
	return crc;
}

static void build_npu_tuple_key(bool is_v6, uint8_t proto,
				const uint8_t src[16], const uint8_t dst[16],
				uint16_t sport, uint16_t dport,
				uint8_t key_out[16])
{
	memset(key_out, 0, 16);
	key_out[3] = (uint8_t)(dport & 0xffU);
	key_out[4] = (uint8_t)((dport >> 8) & 0xffU);
	key_out[5] = (uint8_t)(sport & 0xffU);
	key_out[6] = (uint8_t)((sport >> 8) & 0xffU);
	if (!is_v6) {
		uint32_t dip = ((uint32_t)dst[0] << 24) | ((uint32_t)dst[1] << 16) |
			       ((uint32_t)dst[2] << 8)  | (uint32_t)dst[3];
		uint32_t sip = ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
			       ((uint32_t)src[2] << 8)  | (uint32_t)src[3];
		key_out[7]  = (uint8_t)(dip & 0xffU);
		key_out[8]  = (uint8_t)((dip >> 8) & 0xffU);
		key_out[9]  = (uint8_t)((dip >> 16) & 0xffU);
		key_out[10] = (uint8_t)((dip >> 24) & 0xffU);
		key_out[11] = (uint8_t)(sip & 0xffU);
		key_out[12] = (uint8_t)((sip >> 8) & 0xffU);
		key_out[13] = (uint8_t)((sip >> 16) & 0xffU);
		key_out[14] = (uint8_t)((sip >> 24) & 0xffU);
	} else {
		uint32_t dc = ipv6_nppt_crc32(0, dst, 16);
		dc = ipv6_nppt_crc32(dc, src, 16);
		uint32_t sc = ipv6_nppt_crc32(0, src, 16);
		sc = ipv6_nppt_crc32(sc, dst, 16);
		key_out[7]  = (uint8_t)(dc & 0xffU);
		key_out[8]  = (uint8_t)((dc >> 8) & 0xffU);
		key_out[9]  = (uint8_t)((dc >> 16) & 0xffU);
		key_out[10] = (uint8_t)((dc >> 24) & 0xffU);
		key_out[11] = (uint8_t)(sc & 0xffU);
		key_out[12] = (uint8_t)((sc >> 8) & 0xffU);
		key_out[13] = (uint8_t)((sc >> 16) & 0xffU);
		key_out[14] = (uint8_t)((sc >> 24) & 0xffU);
	}
	key_out[15] = proto;
}

static bool is_private_lan_addr(bool is_v6, const uint8_t a[16])
{
	if (!is_v6) {
		if (a[0] == 10U)
			return true;
		if (a[0] == 172U && (a[1] & 0xf0U) == 16U)
			return true;
		if (a[0] == 192U && a[1] == 168U)
			return true;
		return false;
	}
	return (a[0] & 0xfeU) == 0xfcU || (a[0] == 0xfeU && (a[1] & 0xc0U) == 0x80U);
}

static void decode_sqm_ct_mark(uint32_t mark, uint8_t *q_out, const char **orig_out)
{
	if ((mark & 0xfffffff8U) == 0x53514d00U) {
		*q_out = (uint8_t)(mark & 7U);
		*orig_out = "pinned";
		return;
	}
	if ((mark & 0xffff0000U) != 0x53510000U) {
		*q_out = 4U;
		*orig_out = "default";
		return;
	}

	uint8_t q = (uint8_t)(mark & 7U);
	uint8_t fl = (uint8_t)(mark & 0xf8U);
	*q_out = q;

	if (!(fl & 0x80U)) {
		*orig_out = "observing";
		return;
	}
	if (fl & 0x08U) {
		*orig_out = "whitelist";
		return;
	}
	if (fl & 0x10U) {
		*orig_out = "pinned";
		return;
	}

	uint8_t tag = (uint8_t)((mark >> 11) & 7U);
	switch (tag) {
	case 1: *orig_out = "control"; break;
	case 2: *orig_out = "dscp"; break;
	case 3: *orig_out = "sni"; break;
	case 4: *orig_out = "oaf_sig"; break;
	case 5: *orig_out = "game_udp"; break;
	case 6: *orig_out = "bt_dpi"; break;
	case 7: *orig_out = (fl & 0x20U) ? "bt_learned" : ((q == 6U) ? "bulk_auto" : "bt_learned"); break;
	default:
		*orig_out = (q >= 3U && q <= 5U && (fl & 0x40U)) ? "web" : "default";
		break;
	}
}

struct conn_prev_sample {
	uint64_t hash;
	uint64_t bytes;
	uint64_t pkts;
	uint64_t up_bytes;
	uint64_t down_bytes;
	bool has_dir;
};

struct conn_item {
	char proto[8];
	char family[8];
	char src[64];
	char dst[64];
	char lan_ip[64];
	char peer_ip[64];
	uint16_t sport;
	uint16_t dport;
	uint16_t lan_port;
	uint16_t peer_port;
	char hw[8];
	int meter;
	uint8_t queue;
	const char *origin;
	uint64_t bytes;
	uint64_t up_bytes;
	uint64_t down_bytes;
	uint64_t pkts;
	uint64_t kbps;
	uint64_t up_kbps;
	uint64_t down_kbps;
	uint64_t pps;
	uint32_t cap_id;
	const char *cap_scope;
	uint64_t cap_up_kbps;
	uint64_t cap_down_kbps;
	bool stat_shared;
	uint64_t hash;
};

static uint64_t fnv1a_conn_hash(const char *proto, const char *src, uint16_t sp,
				const char *dst, uint16_t dp)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	char buf[192];
	int n = snprintf(buf, sizeof(buf), "%s|%s|%u|%s|%u", proto, src, sp, dst, dp);

	for (int i = 0; i < n; i++) {
		h ^= (uint8_t)buf[i];
		h *= 0x100000001b3ULL;
	}
	return h;
}

static int cmp_conn_desc(const void *a, const void *b)
{
	const struct conn_item *ca = (const struct conn_item *)a;
	const struct conn_item *cb = (const struct conn_item *)b;

	if (ca->kbps != cb->kbps)
		return (ca->kbps < cb->kbps) ? 1 : -1;
	if (ca->bytes != cb->bytes)
		return (ca->bytes < cb->bytes) ? 1 : -1;
	return 0;
}

static int cmd_connections_json(void)
{
	const uint32_t fcap_cap = 256U;
	struct zte_npu_flows_req freq;
	struct zte_npu_flow_record *frec = calloc(ZTE_NPU_CTL_MAX_FLOWS_BATCH, sizeof(*frec));
	struct zte_npu_sqm_snap_req *snap = calloc(1, sizeof(*snap));
	struct zte_npu_sqm_flow_cap_entry *fcaps = calloc(fcap_cap, sizeof(*fcaps));
	struct zte_npu_clients_resp *cl_resp = calloc(1, sizeof(*cl_resp));

	if (!frec || !snap || !fcaps || !cl_resp) {
		free(frec); free(snap); free(fcaps); free(cl_resp);
		return 1;
	}

	memset(&freq, 0, sizeof(freq));
	int fd = zc_npu_ctl_open(false);
	if (fd >= 0) {
		freq.version = ZTE_NPU_CTL_VERSION;
		freq.max_records = ZTE_NPU_CTL_MAX_FLOWS_BATCH;
		freq.records_ptr = (uint64_t)(uintptr_t)frec;
		(void)zc_npu_ctl_ioctl(fd, ZTE_NPU_CTL_IOC_DUMP_FLOWS, &freq);

		snap->version = ZTE_NPU_CTL_VERSION;
		snap->max_flow_caps = fcap_cap;
		snap->flow_caps_ptr = (uint64_t)(uintptr_t)fcaps;
		(void)zc_npu_ctl_ioctl(fd, ZTE_NPU_CTL_IOC_SQM_SNAP, snap);

		cl_resp->version = ZTE_NPU_CTL_VERSION;
		(void)zc_npu_ctl_ioctl(fd, ZTE_NPU_CTL_IOC_GET_CLIENTS, cl_resp);
		if (fd < 999)
			close(fd);
	}

	uint64_t prev_ts_ns = 0;
	struct conn_prev_sample *prev_arr = calloc(1024, sizeof(*prev_arr));
	size_t n_prev = 0;
	char prev_rel[384];
	const char *prev_path = zc_rel_path(CONN_PREV_PATH, prev_rel, sizeof(prev_rel));
	{
		FILE *pf = fopen(prev_path, "r");
		if (pf && prev_arr) {
			char pline[192];
			if (fgets(pline, sizeof(pline), pf)) {
				unsigned long long ts = 0;
				if (sscanf(pline, "%llu", &ts) == 1)
					prev_ts_ns = (uint64_t)ts;
			}
			while (n_prev < 1024U && fgets(pline, sizeof(pline), pf)) {
				unsigned long long h = 0, b = 0, pk = 0, ub = 0, db = 0;
				int nf = sscanf(pline, "%llx %llu %llu %llu %llu",
						&h, &b, &pk, &ub, &db);
				if (nf >= 3) {
					prev_arr[n_prev].hash = (uint64_t)h;
					prev_arr[n_prev].bytes = (uint64_t)b;
					prev_arr[n_prev].pkts = (uint64_t)pk;
					prev_arr[n_prev].up_bytes = (nf == 5) ? (uint64_t)ub : 0ULL;
					prev_arr[n_prev].down_bytes = (nf == 5) ? (uint64_t)db : 0ULL;
					prev_arr[n_prev].has_dir = (nf == 5);
					n_prev++;
				}
			}
			fclose(pf);
		}
	}
	uint64_t now_ns = zc_mono_ns();
	uint64_t dt_ms = (prev_ts_ns > 0 && now_ns > prev_ts_ns) ?
			 ((now_ns - prev_ts_ns) / 1000000ULL) : 0ULL;

	struct conn_item *conns = calloc(512, sizeof(*conns));
	size_t n_conns = 0;
	uint32_t total_ct = 0;

	char ct_rel[384];
	FILE *cf = fopen(zc_rel_path("/proc/net/nf_conntrack", ct_rel, sizeof(ct_rel)), "r");
	if (cf && conns) {
		char line[1024];
		while (fgets(line, sizeof(line), cf)) {
			bool is_v6 = (strncmp(line, "ipv6", 4) == 0);
			if (!is_v6 && strncmp(line, "ipv4", 4) != 0)
				continue;

			bool is_tcp = (strstr(line, " tcp ") != NULL);
			bool is_udp = !is_tcp && (strstr(line, " udp ") != NULL);
			if (!is_tcp && !is_udp)
				continue;

			char o_src[64] = "", o_dst[64] = "", r_src[64] = "", r_dst[64] = "";
			unsigned int o_sp = 0, o_dp = 0, r_sp = 0, r_dp = 0;
			unsigned long long pk1 = 0, by1 = 0, pk2 = 0, by2 = 0;
			uint32_t mark = 0;
			int src_seen = 0, dst_seen = 0, sp_seen = 0, dp_seen = 0;
			int pk_seen = 0, by_seen = 0;
			bool ct_hw_offload = (strstr(line, "[HW_OFFLOAD]") != NULL);
			bool ct_sw_offload = (strstr(line, "[OFFLOAD]") != NULL);

			char *save = NULL;
			for (char *tok = strtok_r(line, " \t\r\n", &save); tok;
			     tok = strtok_r(NULL, " \t\r\n", &save)) {
				if (strncmp(tok, "src=", 4) == 0) {
					if (src_seen++ == 0)
						snprintf(o_src, sizeof(o_src), "%s", tok + 4);
					else if (src_seen == 2)
						snprintf(r_src, sizeof(r_src), "%s", tok + 4);
				} else if (strncmp(tok, "dst=", 4) == 0) {
					if (dst_seen++ == 0)
						snprintf(o_dst, sizeof(o_dst), "%s", tok + 4);
					else if (dst_seen == 2)
						snprintf(r_dst, sizeof(r_dst), "%s", tok + 4);
				} else if (strncmp(tok, "sport=", 6) == 0) {
					if (sp_seen++ == 0)
						o_sp = (unsigned int)strtoul(tok + 6, NULL, 10);
					else if (sp_seen == 2)
						r_sp = (unsigned int)strtoul(tok + 6, NULL, 10);
				} else if (strncmp(tok, "dport=", 6) == 0) {
					if (dp_seen++ == 0)
						o_dp = (unsigned int)strtoul(tok + 6, NULL, 10);
					else if (dp_seen == 2)
						r_dp = (unsigned int)strtoul(tok + 6, NULL, 10);
				} else if (strncmp(tok, "packets=", 8) == 0) {
					if (pk_seen++ == 0)
						pk1 = strtoull(tok + 8, NULL, 10);
					else if (pk_seen == 2)
						pk2 = strtoull(tok + 8, NULL, 10);
				} else if (strncmp(tok, "bytes=", 6) == 0) {
					if (by_seen++ == 0)
						by1 = strtoull(tok + 6, NULL, 10);
					else if (by_seen == 2)
						by2 = strtoull(tok + 6, NULL, 10);
				} else if (strncmp(tok, "mark=", 5) == 0) {
					mark = (uint32_t)strtoul(tok + 5, NULL, 0);
				}
			}

			if (!o_src[0] || !o_dst[0])
				continue;
			total_ct++;
			if (n_conns >= 512U)
				continue;

			uint8_t oa_s[16] = { 0 }, oa_d[16] = { 0 };
			uint8_t ra_s[16] = { 0 }, ra_d[16] = { 0 };
			int af = is_v6 ? AF_INET6 : AF_INET;
			(void)inet_pton(af, o_src, oa_s);
			(void)inet_pton(af, o_dst, oa_d);
			if (r_src[0])
				(void)inet_pton(af, r_src, ra_s);
			if (r_dst[0])
				(void)inet_pton(af, r_dst, ra_d);

			struct conn_item *ci = &conns[n_conns++];
			snprintf(ci->proto, sizeof(ci->proto), "%s", is_tcp ? "tcp" : "udp");
			snprintf(ci->family, sizeof(ci->family), "%s", is_v6 ? "ipv6" : "ipv4");
			snprintf(ci->src, sizeof(ci->src), "%s", o_src);
			snprintf(ci->dst, sizeof(ci->dst), "%s", o_dst);
			ci->sport = (uint16_t)o_sp;
			ci->dport = (uint16_t)o_dp;

			bool orig_lan = is_private_lan_addr(is_v6, oa_s) ||
					(!is_private_lan_addr(is_v6, ra_s) && o_sp >= 1024U);
			if (orig_lan) {
				snprintf(ci->lan_ip, sizeof(ci->lan_ip), "%s", o_src);
				ci->lan_port = (uint16_t)o_sp;
				snprintf(ci->peer_ip, sizeof(ci->peer_ip), "%s", o_dst);
				ci->peer_port = (uint16_t)o_dp;
			} else {
				snprintf(ci->lan_ip, sizeof(ci->lan_ip), "%s",
					 r_src[0] ? r_src : o_dst);
				ci->lan_port = (uint16_t)(r_sp ? r_sp : o_dp);
				snprintf(ci->peer_ip, sizeof(ci->peer_ip), "%s", o_src);
				ci->peer_port = (uint16_t)o_sp;
			}

			decode_sqm_ct_mark(mark, &ci->queue, &ci->origin);
			ci->meter = -1;
			snprintf(ci->hw, sizeof(ci->hw), "%s",
				 ct_hw_offload ? "npu" : (ct_sw_offload ? "ft" : "sw"));

			uint8_t k_orig[16], k_repl[16];
			uint8_t l4p = is_tcp ? IPPROTO_TCP : IPPROTO_UDP;
			build_npu_tuple_key(is_v6, l4p, oa_s, oa_d,
					    (uint16_t)o_sp, (uint16_t)o_dp, k_orig);
			build_npu_tuple_key(is_v6, l4p, ra_s, ra_d,
					    (uint16_t)r_sp, (uint16_t)r_dp, k_repl);

			uint64_t hw_orig_pk = 0, hw_orig_by = 0;
			uint64_t hw_repl_pk = 0, hw_repl_by = 0;
			for (uint32_t fi = 0; fi < freq.count; fi++) {
				const struct zte_npu_flow_record *fr = &frec[fi];
				bool m_orig = (memcmp(fr->key + 3, k_orig + 3, 13) == 0);
				bool m_repl = (!m_orig && r_src[0] &&
					       memcmp(fr->key + 3, k_repl + 3, 13) == 0);
				if (m_orig || m_repl) {
					snprintf(ci->hw, sizeof(ci->hw), "%s",
						 (fr->flags & ZTE_NPU_FLOW_F_IN_DDR) ? "ddr" : "zcam");
					ci->queue = (uint8_t)(fr->queue & 7U);
					if (fr->flags & ZTE_NPU_FLOW_F_POLICE_SET)
						ci->meter = (int)fr->meter_bucket;
					if (fr->flags & ZTE_NPU_FLOW_F_HAS_STAT) {
						if (fr->flags & ZTE_NPU_FLOW_F_STAT_SHARED) {
							ci->stat_shared = true;
						} else if (m_orig) {
							hw_orig_pk += fr->packets;
							hw_orig_by += fr->bytes;
						} else {
							hw_repl_pk += fr->packets;
							hw_repl_by += fr->bytes;
						}
					}
				}
			}

			uint64_t orig_pk = (pk1 >= hw_orig_pk) ? pk1 : hw_orig_pk;
			uint64_t repl_pk = (pk2 >= hw_repl_pk) ? pk2 : hw_repl_pk;
			uint64_t orig_by = (by1 >= hw_orig_by) ? by1 : hw_orig_by;
			uint64_t repl_by = (by2 >= hw_repl_by) ? by2 : hw_repl_by;
			ci->up_bytes = orig_lan ? orig_by : repl_by;
			ci->down_bytes = orig_lan ? repl_by : orig_by;
			ci->pkts = orig_pk + repl_pk;
			ci->bytes = ci->up_bytes + ci->down_bytes;
			ci->hash = fnv1a_conn_hash(ci->proto, ci->src, ci->sport,
						   ci->dst, ci->dport);

			if (dt_ms >= 200ULL) {
				for (size_t pi = 0; pi < n_prev; pi++) {
					if (prev_arr[pi].hash == ci->hash) {
						if (prev_arr[pi].has_dir) {
							uint64_t du = (ci->up_bytes >= prev_arr[pi].up_bytes) ?
								      (ci->up_bytes - prev_arr[pi].up_bytes) : 0ULL;
							uint64_t dd = (ci->down_bytes >= prev_arr[pi].down_bytes) ?
								      (ci->down_bytes - prev_arr[pi].down_bytes) : 0ULL;
							ci->up_kbps = (du * 8ULL) / dt_ms;
							ci->down_kbps = (dd * 8ULL) / dt_ms;
							ci->kbps = ci->up_kbps + ci->down_kbps;
						} else {
							uint64_t db = (ci->bytes >= prev_arr[pi].bytes) ?
								      (ci->bytes - prev_arr[pi].bytes) : 0ULL;
							ci->kbps = (db * 8ULL) / dt_ms;
							if (ci->up_bytes > 0ULL && ci->down_bytes == 0ULL)
								ci->up_kbps = ci->kbps;
							else if (ci->down_bytes > 0ULL && ci->up_bytes == 0ULL)
								ci->down_kbps = ci->kbps;
						}
						uint64_t dp = (ci->pkts >= prev_arr[pi].pkts) ?
							      (ci->pkts - prev_arr[pi].pkts) : 0ULL;
						ci->pps = (dp * 1000ULL) / dt_ms;
						break;
					}
				}
			}

			uint8_t lan_bin[16] = { 0 }, peer_bin[16] = { 0 };
			(void)inet_pton(af, ci->lan_ip, lan_bin);
			(void)inet_pton(af, ci->peer_ip, peer_bin);
			size_t alen = is_v6 ? 16U : 4U;
			uint32_t out_fcaps = snap->out_flow_caps <= fcap_cap ?
					     snap->out_flow_caps : fcap_cap;
			for (uint32_t ci_idx = 0; ci_idx < out_fcaps; ci_idx++) {
				const struct zte_npu_sqm_flow_cap_entry *fc = &fcaps[ci_idx];
				if (fc->has_peer & 2U)
					continue;
				bool fc_v6 = (fc->family == AF_INET6 || fc->family == 10U);
				if (fc_v6 != is_v6)
					continue;
				if (fc->proto != 0U && fc->proto != l4p)
					continue;
				if (memcmp(fc->lan_addr, lan_bin, alen) != 0)
					continue;
				if ((fc->has_peer & 1U) && memcmp(fc->peer_addr, peer_bin, alen) != 0)
					continue;
				if (fc->lport != 0U && fc->lport != ci->lan_port)
					continue;
				if (fc->pport != 0U && fc->pport != ci->peer_port)
					continue;
				ci->cap_id = fc->id;
				ci->cap_scope = (fc->scope == 0U) ? "flow" : "group";
				ci->cap_up_kbps = fc->up_kbps;
				ci->cap_down_kbps = fc->down_kbps;
				if (fc->scope == 0U)
					break;
			}
		}
		fclose(cf);
	}

	if (conns) {
		char tmp_prev[432];
		int tn = snprintf(tmp_prev, sizeof(tmp_prev), "%s.tmp.%d",
				  prev_path, (int)getpid());
		if (tn > 0 && (size_t)tn < sizeof(tmp_prev)) {
			FILE *wf = fopen(tmp_prev, "w");
			if (wf) {
				fprintf(wf, "%llu\n", (unsigned long long)now_ns);
				for (size_t i = 0; i < n_conns; i++) {
					fprintf(wf, "%llx %llu %llu %llu %llu\n",
						(unsigned long long)conns[i].hash,
						(unsigned long long)conns[i].bytes,
						(unsigned long long)conns[i].pkts,
						(unsigned long long)conns[i].up_bytes,
						(unsigned long long)conns[i].down_bytes);
				}
				bool io_ok = !ferror(wf);
				if (fclose(wf) == 0 && io_ok && rename(tmp_prev, prev_path) == 0)
					(void)0;
				else
					(void)unlink(tmp_prev);
			}
		}
		if (n_conns > 1U)
			qsort(conns, n_conns, sizeof(conns[0]), cmp_conn_desc);
	}

	struct zc_buf jb;
	zc_buf_init(&jb, 8192);
	zc_buf_printf(&jb,
		      "{\"total\":%u,\"hw_zcam\":%u,\"hw_ddr\":%u,"
		      "\"cap_buckets\":%u,\"cap_buckets_max\":%u,\"flow_caps\":",
		      (unsigned int)total_ct,
		      (unsigned int)freq.total_zcam,
		      (unsigned int)freq.total_ddr,
		      (unsigned int)snap->cap_buckets,
		      (unsigned int)(snap->cap_buckets_max ? snap->cap_buckets_max : 2028U));
	{
		struct zc_oaf_catalog c_cat;
		(void)zc_oaf_catalog_load_tmpfs(&c_cat);
		append_flow_caps_json(&jb, &c_cat, fcaps, snap->out_flow_caps);
		zc_oaf_catalog_free(&c_cat);
	}
	zc_buf_puts(&jb, ",\"host_limits\":");
	append_host_limits_json(&jb, cl_resp);
	zc_buf_puts(&jb, ",\"connections\":[");

	size_t emit_lim = n_conns < 200U ? n_conns : 200U;
	for (size_t i = 0; i < emit_lim; i++) {
		const struct conn_item *c = &conns[i];
		if (i > 0)
			zc_buf_puts(&jb, ",");
		zc_buf_puts(&jb, "{\"proto\":");
		zc_buf_json_str(&jb, c->proto);
		zc_buf_puts(&jb, ",\"family\":");
		zc_buf_json_str(&jb, c->family);
		zc_buf_puts(&jb, ",\"src\":");
		zc_buf_json_str(&jb, c->src);
		zc_buf_printf(&jb, ",\"sport\":%u,\"dst\":", (unsigned int)c->sport);
		zc_buf_json_str(&jb, c->dst);
		zc_buf_printf(&jb, ",\"dport\":%u,\"lan_ip\":", (unsigned int)c->dport);
		zc_buf_json_str(&jb, c->lan_ip);
		zc_buf_printf(&jb, ",\"lan_port\":%u,\"peer_ip\":", (unsigned int)c->lan_port);
		zc_buf_json_str(&jb, c->peer_ip);
		zc_buf_printf(&jb, ",\"peer_port\":%u,\"hw\":", (unsigned int)c->peer_port);
		zc_buf_json_str(&jb, c->hw);
		zc_buf_printf(&jb, ",\"meter\":%d,\"queue\":%u,\"origin\":",
			      c->meter, (unsigned int)c->queue);
		zc_buf_json_str(&jb, c->origin ? c->origin : "default");
		zc_buf_printf(&jb,
			      ",\"bytes\":%llu,\"pkts\":%llu,\"kbps\":%llu,"
			      "\"up_kbps\":%llu,\"down_kbps\":%llu,\"pps\":%llu,"
			      "\"cap_id\":%u,\"cap_scope\":",
			      (unsigned long long)c->bytes,
			      (unsigned long long)c->pkts,
			      (unsigned long long)c->kbps,
			      (unsigned long long)c->up_kbps,
			      (unsigned long long)c->down_kbps,
			      (unsigned long long)c->pps,
			      (unsigned int)c->cap_id);
		zc_buf_json_str(&jb, c->cap_scope ? c->cap_scope : "");
		zc_buf_printf(&jb,
			      ",\"cap_up_kbps\":%llu,\"cap_down_kbps\":%llu,\"stat_scope\":\"%s\"}",
			      (unsigned long long)c->cap_up_kbps,
			      (unsigned long long)c->cap_down_kbps,
			      c->stat_shared ? "group" : "flow");
	}
	zc_buf_puts(&jb, "]}\n");

	if (!jb.oom && jb.data)
		fputs(jb.data, stdout);

	zc_buf_free(&jb);
	free(conns);
	free(prev_arr);
	free(frec); free(snap); free(fcaps); free(cl_resp);
	return 0;
}

/* --- Policy / OAF / nftables Pipe Engine --- */
static void sync_dnsmasq_sets(bool enable_dns, const struct zc_buf *dnsmasq_rules)
{
	char rel[384], dir_rel[384];
	const char *target = zc_rel_path(DNSMASQ_SET_PATH, rel, sizeof(rel));

	if (!enable_dns || !dnsmasq_rules || dnsmasq_rules->len == 0) {
		if (unlink(target) == 0 && !zc_root_prefix()[0] &&
		    access("/etc/init.d/dnsmasq", X_OK) == 0) {
			char *av[] = { "/etc/init.d/dnsmasq", "reload", NULL };
			struct zc_buf dummy;
			zc_buf_init(&dummy, 128);
			(void)zc_exec_capture(av, &dummy);
			zc_buf_free(&dummy);
		}
		return;
	}

	if (!zc_root_prefix()[0] && access("/usr/sbin/dnsmasq", X_OK) == 0) {
		char *vav[] = { "/usr/sbin/dnsmasq", "-v", NULL };
		struct zc_buf vb;
		zc_buf_init(&vb, 512);
		(void)zc_exec_capture(vav, &vb);
		bool has_nftset = (vb.data && strstr(vb.data, " nftset") != NULL);
		zc_buf_free(&vb);
		if (!has_nftset) {
			(void)unlink(target);
			return;
		}
	}

	(void)mkdir(zc_rel_path("/tmp/dnsmasq.d", dir_rel, sizeof(dir_rel)), 0755);

	FILE *ef = fopen(target, "rb");
	if (ef) {
		fseek(ef, 0, SEEK_END);
		long sz = ftell(ef);
		if (sz == (long)dnsmasq_rules->len) {
			fseek(ef, 0, SEEK_SET);
			char *old = malloc((size_t)sz + 1U);
			if (old && fread(old, 1, (size_t)sz, ef) == (size_t)sz &&
			    memcmp(old, dnsmasq_rules->data, (size_t)sz) == 0) {
				free(old);
				fclose(ef);
				return;
			}
			free(old);
		}
		fclose(ef);
	}

	char tmp_p[432];
	int tn = snprintf(tmp_p, sizeof(tmp_p), "%s.tmp.%d", target, (int)getpid());
	if (tn <= 0 || (size_t)tn >= sizeof(tmp_p))
		return;
	FILE *wf = fopen(tmp_p, "wb");
	if (!wf)
		return;
	size_t nw = dnsmasq_rules->len > 0 ?
		    fwrite(dnsmasq_rules->data, 1, dnsmasq_rules->len, wf) : 0U;
	if (fclose(wf) != 0 || nw != dnsmasq_rules->len || rename(tmp_p, target) != 0) {
		(void)unlink(tmp_p);
		return;
	}

	if (!zc_root_prefix()[0] && access("/etc/init.d/dnsmasq", X_OK) == 0) {
		char *av[] = { "/etc/init.d/dnsmasq", "reload", NULL };
		struct zc_buf dummy;
		zc_buf_init(&dummy, 128);
		(void)zc_exec_capture(av, &dummy);
		zc_buf_free(&dummy);
	}
}

static int cmd_oaf_reload(void)
{
	struct zc_uci_doc doc;
	bool sq_enabled = false, is_smart = false;
	bool en_builtin = false, en_custom = false, en_dns = false;

	if (zc_uci_load(SQM_UCI_PATH, &doc) == 0) {
		const struct zc_uci_sec *wan = zc_uci_find_named(&doc, "wan", "wan");
		if (wan) {
			sq_enabled = zc_uci_get_bool(wan, "enabled", false);
			is_smart = sq_enabled &&
				   strcasecmp(zc_uci_get(wan, "profile", "smart"),
					      "balanced") != 0;
			if (is_smart) {
				en_builtin = zc_uci_get_bool(wan, "enable_oaf_sigs", true);
				en_custom = zc_uci_get_bool(wan, "enable_custom_oaf", true);
				en_dns = zc_uci_get_bool(wan, "enable_dns_sets", true);
			}
		}
		zc_uci_free(&doc);
	}

	if (!sq_enabled || !is_smart) {
		/* Still refresh catalog tmpfs metadata while keeping active kernel DPI/dnsmasq sets clean */
		struct zc_buf dummy_cmd;
		zc_buf_init(&dummy_cmd, 128);
		(void)zc_oaf_build_sqm_cmds(NULL, false, NULL, true, &dummy_cmd, NULL, NULL);
		zc_buf_free(&dummy_cmd);
		(void)zc_npu_sqm_cmd("domain clear\nsig clear\n", 23U);
		sync_dnsmasq_sets(false, NULL);
		return 0;
	}

	struct zc_buf cmds, dns;
	zc_buf_init(&cmds, 4096);
	zc_buf_init(&dns, 2048);
	int rc = zc_oaf_build_sqm_cmds(NULL, en_builtin, NULL, en_custom,
				       &cmds, &dns, NULL);
	if (rc == 0 && cmds.len > 0)
		rc = zc_npu_sqm_cmd(cmds.data, cmds.len);
	if (rc == 0)
		sync_dnsmasq_sets(en_dns, &dns);

	if (cmds.data)
		zc_secure_zero(cmds.data, cmds.len);
	zc_buf_free(&cmds);
	zc_buf_free(&dns);
	return rc == 0 ? 0 : 1;
}

static void append_nft_port_match(struct zc_buf *nb, const char *dir_kw,
				  const char *expr)
{
	char norm[160];
	bool neg = false, multi = false;

	if (!expr || !*expr)
		return;
	if (!zc_format_port_spec(expr, norm, sizeof(norm), &neg, &multi))
		return;
	if (multi)
		zc_buf_printf(nb, " %s %s{ %s }", dir_kw, neg ? "!= " : "", norm);
	else
		zc_buf_printf(nb, " %s %s%s", dir_kw, neg ? "!= " : "", norm);
}

static void append_nft_addr_match(struct zc_buf *nb, bool is_v6,
				  const char *dir_kw, const char *val)
{
	if (!val || !*val)
		return;
	if (!zc_valid_nft_addr_expr(val, is_v6))
		return;
	const char *ip_kw = is_v6 ? "ip6" : "ip";
	if (val[0] == '@') {
		size_t n = strlen(val);
		if (val[n - 1] == '4' || val[n - 1] == '6') {
			bool set_v6 = (val[n - 1] == '6');
			if (set_v6 != is_v6)
				return;
			zc_buf_printf(nb, " %s %s %s", ip_kw, dir_kw, val);
		} else {
			zc_buf_printf(nb, " %s %s %s%c", ip_kw, dir_kw,
				      val, is_v6 ? '6' : '4');
		}
		return;
	}
	if (is_v6 && strncmp(val, "::", 2) == 0 && strstr(val, "/::") != NULL) {
		const char *sl = strchr(val, '/');
		zc_buf_printf(nb, " ip6 %s & %s == %.*s",
			      dir_kw, sl + 1, (int)(sl - val), val);
		return;
	}
	zc_buf_printf(nb, " %s %s %s", ip_kw, dir_kw, val);
}

static uint32_t rule_target_ctmark(const char *tgt)
{
	if (!tgt || !*tgt)
		return 0x535100d1U;
	if (!strcasecmp(tgt, "exempt"))
		return 0x535100c8U;
	if (!strcasecmp(tgt, "game"))
		return 0x535128d1U;
	if (!strcasecmp(tgt, "bt"))
		return 0x535138e7U;
	if (!strcasecmp(tgt, "bulk"))
		return 0x53513ce6U;
	if ((tgt[0] == 'q' || tgt[0] == 'Q') && tgt[1] >= '0' &&
	    tgt[1] <= '7' && tgt[2] == '\0') {
		uint32_t q = (uint32_t)(tgt[1] - '0');
		uint32_t meta = (q == 6U) ? 0x0400U : 0U;
		return 0x535100d0U | meta | q;
	}
	return 0x535100d1U;
}

static void build_nft_table(const struct zc_uci_doc *doc,
			    const struct zc_uci_sec *wan_sec,
			    bool is_smart,
			    const struct eff_mac_pol *eff, size_t neff,
			    const struct arp_entry *arps, size_t narp,
			    const struct lease_entry *leases, size_t nlease,
			    const struct arp_entry *neigh6, size_t nneigh6,
			    struct zc_buf *nb)
{
	static const char * const stems[] = {
		"zte_q0", "zte_q1", "zte_q2", "zte_q3", "zte_q4", "zte_q5",
		"zte_game", "zte_bulk", "zte_bt"
	};
	static const uint32_t stem_marks[] = {
		0x535118c0U, 0x535118c1U, 0x535118c2U,
		0x535118c3U, 0x535118c4U, 0x535118c5U,
		0x53511ac1U, 0x53511cc6U, 0x535118e7U
	};

	zc_buf_puts(nb, "table inet zte_sqm\ndelete table inet zte_sqm\n");
	zc_buf_puts(nb, "table inet zte_sqm {\n");

	zc_buf_puts(nb,
		    "\tset zte_mac_block { type ether_addr; }\n"
		    "\tset zte_mac_noquic { type ether_addr; }\n"
		    "\tset zte_mac_nodoh { type ether_addr; }\n"
		    "\tset zte_block_ip4 { type ipv4_addr; }\n"
		    "\tset zte_block_ip6 { type ipv6_addr; }\n");
	if (is_smart) {
		zc_buf_puts(nb, "\tset zte_mac_vip { type ether_addr; }\n");
		for (size_t i = 0; i < sizeof(stems) / sizeof(stems[0]); i++) {
			zc_buf_printf(nb,
				      "\tset %s4 { type ipv4_addr; flags interval,timeout; timeout 2h; }\n"
				      "\tset %s6 { type ipv6_addr; flags interval,timeout; timeout 2h; }\n",
				      stems[i], stems[i]);
		}
	}

	zc_buf_puts(nb,
		    "\tchain mac_guard {\n"
		    "\t\ttype filter hook forward priority filter - 10; policy accept;\n"
		    "\t\tct mark 0x5351fffe meta l4proto tcp counter reject with tcp reset comment \"SQM_RULE:L7_App_Policy_Drop\"\n"
		    "\t\tct mark 0x5351fffe counter drop comment \"SQM_RULE:L7_App_Policy_Drop\"\n"
		    "\t\tether saddr @zte_mac_block counter drop comment \"SQM_RULE:MAC_Time_Block\"\n"
		    "\t\tip saddr @zte_block_ip4 counter drop comment \"SQM_RULE:MAC_Time_Block\"\n"
		    "\t\tip daddr @zte_block_ip4 counter drop comment \"SQM_RULE:MAC_Time_Block\"\n"
		    "\t\tip6 saddr @zte_block_ip6 counter drop comment \"SQM_RULE:MAC_Time_Block\"\n"
		    "\t\tip6 daddr @zte_block_ip6 counter drop comment \"SQM_RULE:MAC_Time_Block\"\n"
		    "\t\tether saddr @zte_mac_noquic udp dport 443 counter reject comment \"SQM_RULE:QUIC_Fallback_SNI\"\n"
		    "\t\tether saddr @zte_mac_nodoh meta l4proto { tcp, udp } th dport 853 counter drop comment \"SQM_RULE:DoT_Guard_Block\"\n"
		    "\t}\n");

	if (!is_smart) {
		zc_buf_puts(nb, "}\n");
		append_mac_nft_set_elements(nb, eff, neff, arps, narp,
					    leases, nlease, neigh6, nneigh6, false);
		return;
	}

	zc_buf_puts(nb, "\tchain classify {\n"
			"\t\ttype filter hook forward priority mangle - 5; policy accept;\n"
			"\t\tether saddr @zte_mac_vip counter ct mark set 0x535138d9 comment \"SQM_RULE:MAC_VIP_Priority\"\n");

	if (zc_uci_get_bool(wan_sec, "preset_wifi_calling", true)) {
		zc_buf_puts(nb,
			    "\t\tudp dport { 500, 4500 } ct mark == 0 counter ct mark set 0x535108d0 comment \"SQM_RULE:WiFi_Calling\"\n");
	}
	if (zc_uci_get_bool(wan_sec, "preset_cloud_gaming", true)) {
		zc_buf_puts(nb,
			    "\t\tudp dport { 8000-8010, 47998-48010, 49003-49006 } ct mark == 0 counter ct mark set 0x535128d1 comment \"SQM_RULE:Cloud_Gaming\"\n"
			    "\t\ttcp dport { 47984, 47989, 48010 } ct mark == 0 counter ct mark set 0x535128d1 comment \"SQM_RULE:Cloud_Gaming\"\n");
	}

	for (const struct zc_uci_sec *r = doc ? doc->secs : NULL; r; r = r->next) {
		if (strcmp(r->type, "rule") != 0)
			continue;
		if (!zc_uci_get_bool(r, "enabled", true))
			continue;

		const char *rname = zc_uci_get(r, "name", "Rule");
		const char *fam = zc_uci_get(r, "family", "any");
		const char *proto = zc_uci_get(r, "proto", "any");
		const char *sip = zc_uci_get(r, "src_ip", "");
		const char *dip = zc_uci_get(r, "dst_ip", "");
		const char *sp = zc_uci_get(r, "src_port", "");
		const char *dp = zc_uci_get(r, "dst_port", "");
		const char *dscp = zc_uci_get(r, "dscp", "");
		const char *tgt = zc_uci_get(r, "target", "q1");
		uint32_t mark = rule_target_ctmark(tgt);

		char safe_name[48];
		size_t sw = 0;
		for (size_t k = 0; rname[k] && sw + 1U < sizeof(safe_name); k++) {
			unsigned char c = (unsigned char)rname[k];
			if (c != '"' && c != '\\' && c >= 0x20U && c <= 0x7eU)
				safe_name[sw++] = (char)c;
		}
		safe_name[sw] = '\0';

		char norm_dscp[24] = "";
		if ((*sp && !zc_valid_port_spec(sp)) ||
		    (*dp && !zc_valid_port_spec(dp)) ||
		    (*dscp && (!zc_valid_dscp(dscp) ||
			       !zc_format_dscp(dscp, norm_dscp, sizeof(norm_dscp)))) ||
		    (*sip && !zc_valid_nft_addr_expr(sip, false) && !zc_valid_nft_addr_expr(sip, true)) ||
		    (*dip && !zc_valid_nft_addr_expr(dip, false) && !zc_valid_nft_addr_expr(dip, true))) {
			fprintf(stderr, "sqm-npu-ctl: skipping malformed UCI rule '%s'\n",
				safe_name[0] ? safe_name : "Rule");
			continue;
		}

		for (int fv = 0; fv < 2; fv++) {
			bool is_v6 = (fv == 1);
			if (!strcasecmp(fam, "ipv4") && is_v6)
				continue;
			if (!strcasecmp(fam, "ipv6") && !is_v6)
				continue;
			if (*sip && !zc_valid_nft_addr_expr(sip, is_v6))
				continue;
			if (*dip && !zc_valid_nft_addr_expr(dip, is_v6))
				continue;
			if (*sip && sip[0] == '@') {
				size_t sn = strlen(sip);
				if ((sip[sn - 1] == '4' && is_v6) || (sip[sn - 1] == '6' && !is_v6))
					continue;
			}
			if (*dip && dip[0] == '@') {
				size_t dn = strlen(dip);
				if ((dip[dn - 1] == '4' && is_v6) || (dip[dn - 1] == '6' && !is_v6))
					continue;
			}
			if (!*sip && !*dip && !*norm_dscp && !strcasecmp(fam, "any") && is_v6)
				continue;

			const char *protos[2] = { NULL, NULL };
			int npr = 1;
			if (!strcasecmp(proto, "tcp"))
				protos[0] = "tcp";
			else if (!strcasecmp(proto, "udp"))
				protos[0] = "udp";
			else if (!strcasecmp(proto, "tcp_udp") || (*sp || *dp)) {
				protos[0] = "tcp";
				protos[1] = "udp";
				npr = 2;
			}

			for (int pi = 0; pi < npr; pi++) {
				zc_buf_puts(nb, "\t\t");
				if (!*sip && !*dip && !*norm_dscp && strcasecmp(fam, "any") != 0)
					zc_buf_printf(nb, "meta nfproto %s", is_v6 ? "ipv6" : "ipv4");
				append_nft_addr_match(nb, is_v6, "saddr", sip);
				append_nft_addr_match(nb, is_v6, "daddr", dip);
				if (*norm_dscp)
					zc_buf_printf(nb, " %s dscp %s", is_v6 ? "ip6" : "ip", norm_dscp);
				if (protos[pi]) {
					zc_buf_printf(nb, " %s", protos[pi]);
					append_nft_port_match(nb, "sport", sp);
					append_nft_port_match(nb, "dport", dp);
				}
				zc_buf_printf(nb,
					      " counter ct mark set 0x%08x comment \"SQM_RULE:%s\"\n",
					      mark, safe_name[0] ? safe_name : "Rule");
			}
		}
	}

	if (zc_uci_get_bool(wan_sec, "enable_dns_sets", true)) {
		for (size_t i = 0; i < sizeof(stems) / sizeof(stems[0]); i++) {
			zc_buf_printf(nb,
				      "\t\tct mark == 0 ip daddr @%s4 ct mark set 0x%08x\n"
				      "\t\tct mark == 0 ip6 daddr @%s6 ct mark set 0x%08x\n",
				      stems[i], stem_marks[i], stems[i], stem_marks[i]);
		}
	}

	zc_buf_puts(nb, "\t}\n}\n");
	/* Populate MAC block/IP/VIP sets inside the SAME atomic `nft -f -` transaction */
	append_mac_nft_set_elements(nb, eff, neff, arps, narp,
				    leases, nlease, neigh6, nneigh6, true);
}

static bool sqm_is_direct_eth_port(const char *ifname)
{
	char pbuf[320], rel[384], lbuf[256];
	ssize_t n;

	if (!ifname || !*ifname || strlen(ifname) >= 16U ||
	    ifname[0] == '.' || strchr(ifname, '.') != NULL ||
	    zc_is_companion_internal_port(ifname))
		return false;
	snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%.15s/device/driver", ifname);
	n = readlink(zc_rel_path(pbuf, rel, sizeof(rel)), lbuf, sizeof(lbuf) - 1);
	if (n > 0) {
		lbuf[n] = '\0';
		const char *base = strrchr(lbuf, '/');
		const char *drv = base ? (base + 1) : lbuf;
		return strcmp(drv, "zx279133-eth") == 0 ||
		       strcmp(drv, "zx279133-sg351-ge") == 0;
	}
	return strncmp(ifname, "lan", 3) == 0 &&
	       isdigit((unsigned char)ifname[3]);
}

static bool sqm_port_in_wan_req(const char *ifname,
				const struct zte_npu_wan_ports_req *wreq)
{
	if (!wreq || !ifname || !*ifname)
		return false;
	for (uint32_t i = 0; i < wreq->count && i < ZTE_NPU_WAN_MAX_PORTS; i++) {
		if (strcmp(ifname, wreq->ifnames[i]) == 0)
			return true;
	}
	for (uint32_t i = 0; i < wreq->active_count && i < ZTE_NPU_WAN_MAX_PORTS; i++) {
		if (strcmp(ifname, wreq->active_ifnames[i]) == 0)
			return true;
	}
	return false;
}

static void collect_lan_shaper_ports(const char *wan_phys,
				     const struct zte_npu_wan_ports_req *wreq,
				     char out_ports[8][16], size_t *out_cnt)
{
	char rel[384];
	DIR *dir = opendir(zc_rel_path("/sys/class/net", rel, sizeof(rel)));
	bool has_lan_cpu0 = false;

	*out_cnt = 0;
	if (!dir)
		return;

	struct dirent *de;
	while ((de = readdir(dir)) != NULL) {
		if (strcmp(de->d_name, "lan-cpu0") == 0) {
			has_lan_cpu0 = true;
			break;
		}
	}
	rewinddir(dir);

	if (has_lan_cpu0) {
		if (!wan_phys || strcmp(wan_phys, "lan-cpu0") != 0) {
			snprintf(out_ports[0], 16, "lan-cpu0");
			*out_cnt = 1;
		}
		closedir(dir);
		return;
	}

	while ((de = readdir(dir)) != NULL && *out_cnt < 8U) {
		if (!sqm_is_direct_eth_port(de->d_name))
			continue;
		if ((wan_phys && strcmp(de->d_name, wan_phys) == 0) ||
		    sqm_port_in_wan_req(de->d_name, wreq))
			continue;
		snprintf(out_ports[*out_cnt], 16, "%.15s", de->d_name);
		(*out_cnt)++;
	}
	closedir(dir);
}

static void reapply_saved_host_limits(const struct zc_uci_doc *doc)
{
	if (!doc)
		return;
	bool any = false;
	for (const struct zc_uci_sec *s = doc->secs; s; s = s->next) {
		if (strcmp(s->type, "host_limit") != 0)
			continue;
		uint8_t mac[6];
		if (!parse_mac_str(zc_uci_get(s, "mac", ""), mac))
			continue;
		uint32_t up_k = zc_uci_get_u32(s, "up_kbps", 0);
		uint32_t dn_k = zc_uci_get_u32(s, "down_kbps", 0);
		if (up_k == 0 && dn_k == 0)
			continue;

		if (!any) {
			struct zte_npu_qos_op_req fl = {
				.version = ZTE_NPU_CTL_VERSION,
				.op = ZTE_NPU_QOS_OP_SET_FLAGS,
				.flags_mask = ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
				.flags_val = ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
			};
			int frc = zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &fl, true);
			if (frc < 0)
				fprintf(stderr,
					"sqm-npu-ctl: enable mac_limit flag failed: %s\n",
					strerror(-frc));
			any = true;
		}
		struct zte_npu_client_req creq;
		memset(&creq, 0, sizeof(creq));
		memcpy(creq.mac, mac, 6);
		creq.upload_bps = (uint64_t)up_k * 125ULL;
		creq.download_bps = (uint64_t)dn_k * 125ULL;
		int crc = zc_npu_ctl_call(ZTE_NPU_CTL_IOC_SET_CLIENT, &creq, true);
		if (crc < 0 && crc != -ENOENT) {
			char ms[20];
			format_mac_str(mac, ms);
			fprintf(stderr,
				"sqm-npu-ctl: reapply host_limit %s failed: %s\n",
				ms, strerror(-crc));
		}
	}
}

static int cmd_stop_policy(void)
{
	char rel_args[384], rel_st[384], rel_gf[384], rel_gs[384], rel_hf[384];

	/* Hold .zbh.lock across final flush + flag unlink to eliminate stop race */
	int hlock = sqm_hist_lock_acquire();
	(void)cmd_hist_flush(true, false, false);
	(void)unlink(zc_rel_path(SQM_HIST_FLAG_PATH, rel_hf, sizeof(rel_hf)));
	sqm_hist_lock_release(hlock);

	(void)unlink(zc_rel_path(AUTORATE_ARGS_PATH, rel_args, sizeof(rel_args)));
	(void)unlink(zc_rel_path(AUTORATE_STATE_PATH, rel_st, sizeof(rel_st)));
	(void)unlink(zc_rel_path(MAC_GUARD_FLAG_PATH, rel_gf, sizeof(rel_gf)));
	(void)unlink(zc_rel_path(MAC_GUARD_STATE_PATH, rel_gs, sizeof(rel_gs)));
	sync_dnsmasq_sets(false, NULL);

	if (zc_root_prefix()[0] || access("/usr/sbin/nft", X_OK) == 0) {
		const char *del_nft = "table inet zte_sqm\ndelete table inet zte_sqm\n";
		char *nav[] = { "/usr/sbin/nft", "-f", "-", NULL };
		(void)zc_exec_pipe_stdin(nav, del_nft, strlen(del_nft));
	}

	(void)zc_npu_sqm_cmd("mac-policy clear\nflow-cap clear\nenable 0\n", 41U);

	struct zte_npu_qos_status *qst = calloc(1, sizeof(*qst));
	if (qst) {
		qst->version = ZTE_NPU_CTL_VERSION;
		if (zc_npu_ctl_call(ZTE_NPU_CTL_IOC_GET_QOS_STATUS, qst, false) == 0) {
			for (uint32_t i = 0; i < qst->shaper_count && i < ZTE_NPU_QOS_MAX_SHAPERS; i++) {
				struct zte_npu_qos_op_req op = {
					.version = ZTE_NPU_CTL_VERSION,
					.op = ZTE_NPU_QOS_OP_CLEAR_SHAPER,
					.queue = qst->shapers[i].queue,
				};
				snprintf(op.ifname, sizeof(op.ifname), "%s", qst->shapers[i].ifname);
				(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &op, true);
			}
			for (uint32_t i = 0; i < qst->sched_count && i < ZTE_NPU_QOS_MAX_SCHEDS; i++) {
				struct zte_npu_qos_op_req op = {
					.version = ZTE_NPU_CTL_VERSION,
					.op = ZTE_NPU_QOS_OP_CLEAR_SCHED,
				};
				snprintf(op.ifname, sizeof(op.ifname), "%s", qst->scheds[i].ifname);
				(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &op, true);
			}
		}
		free(qst);
	}

	struct zte_npu_qos_op_req fl = {
		.version = ZTE_NPU_CTL_VERSION,
		.op = ZTE_NPU_QOS_OP_SET_FLAGS,
		.flags_mask = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED,
		.flags_val = 0U,
	};
	(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &fl, true);
	return 0;
}

static int cmd_apply_policy(bool notify_procd)
{
	struct zc_uci_doc doc;
	int err = 0;

	if (zc_uci_load(SQM_UCI_PATH, &doc) < 0)
		return cmd_stop_policy();

	const struct zc_uci_sec *wan = zc_uci_find_named(&doc, "wan", "wan");
	if (!wan || !zc_uci_get_bool(wan, "enabled", false)) {
		(void)cmd_stop_policy();
		reconcile_orphan_mac_policers(&doc, NULL, 0);
		reapply_saved_host_limits(&doc);
		zc_uci_free(&doc);
		if (notify_procd && !zc_root_prefix()[0] &&
		    access("/etc/init.d/sqm-npu", X_OK) == 0) {
			char *av[] = { "/etc/init.d/sqm-npu", "reload", NULL };
			struct zc_buf dummy;
			zc_buf_init(&dummy, 64);
			setenv("SQM_NPU_SKIP_APPLY", "1", 1);
			(void)zc_exec_capture(av, &dummy);
			unsetenv("SQM_NPU_SKIP_APPLY");
			zc_buf_free(&dummy);
		}
		return 0;
	}

	struct zte_npu_wan_ports_req wreq;
	zc_collect_wan_phys_ports(&wreq);
	(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS, &wreq, true);

	const char *cfg_wan = zc_uci_get(wan, "wan_ifname", "");
	char wan_l3[16] = "", wan_phys[16] = "";
	if (cfg_wan && *cfg_wan && strcmp(cfg_wan, "auto") != 0) {
		if (!zc_valid_ifname(cfg_wan) || zc_is_companion_internal_port(cfg_wan)) {
			fprintf(stderr, "sqm-npu-ctl: invalid wan_ifname '%s', falling back to auto\n",
				cfg_wan);
			cfg_wan = "auto";
		}
	}
	if (cfg_wan && *cfg_wan && strcmp(cfg_wan, "auto") != 0) {
		snprintf(wan_l3, sizeof(wan_l3), "%.15s", cfg_wan);
		snprintf(wan_phys, sizeof(wan_phys), "%.15s", cfg_wan);
		char *dot = strchr(wan_phys, '.');
		if (dot)
			*dot = '\0';
		if (strncmp(wan_phys, "pppoe-", 6) == 0 && wreq.count > 0 &&
		    zc_valid_ifname(wreq.ifnames[0]))
			snprintf(wan_phys, sizeof(wan_phys), "%.15s", wreq.ifnames[0]);
	} else if (wreq.count > 0 && zc_valid_ifname(wreq.ifnames[0])) {
		snprintf(wan_phys, sizeof(wan_phys), "%.15s", wreq.ifnames[0]);
		snprintf(wan_l3, sizeof(wan_l3), "%.15s", wreq.ifnames[0]);
	} else {
		snprintf(wan_phys, sizeof(wan_phys), "wan");
		snprintf(wan_l3, sizeof(wan_l3), "auto");
	}

	uint32_t upload = zc_uci_get_u32(wan, "upload", 0);
	uint32_t download = zc_uci_get_u32(wan, "download", 0);
	const char *profile = zc_uci_get(wan, "profile", "smart");
	bool is_smart = (strcasecmp(profile, "balanced") != 0);
	bool strict_q0 = is_smart && zc_uci_get_bool(wan, "strict_q0", false);
	uint32_t weights[8];
	(void)parse_weights_str(zc_uci_get(wan, "wan_weights", NULL), weights);

	int rc = 0;
	bool was_sqm_enabled = false;
	{
		struct zte_npu_qos_status *qst = calloc(1, sizeof(*qst));
		if (qst) {
			qst->version = ZTE_NPU_CTL_VERSION;
			if (zc_npu_ctl_call(ZTE_NPU_CTL_IOC_GET_QOS_STATUS, qst, false) == 0)
				was_sqm_enabled = (qst->flags & ZTE_NPU_QOS_F_SQM_ENABLED) != 0U;
			free(qst);
		}
	}

	/* 1. Stage/configure WAN upload shaper, Q0 safety cap, and Q0..Q7 scheduler BEFORE enabling SQM */
	if (wan_phys[0]) {
		struct zte_npu_qos_op_req op;
		memset(&op, 0, sizeof(op));
		op.version = ZTE_NPU_CTL_VERSION;
		snprintf(op.ifname, sizeof(op.ifname), "%s", wan_phys);
		op.queue = 8U;
		if (upload > 0) {
			op.op = ZTE_NPU_QOS_OP_SET_SHAPER;
			op.rate_kbps = upload;
			rc = zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &op, true);
			if (rc < 0) {
				fprintf(stderr, "sqm-npu-ctl: wan shaper %s (%u kbps) failed: %s\n",
					wan_phys, upload, strerror(-rc));
				err = 1;
			}

			uint32_t q0_pct = zc_uci_get_u32(wan, "q0_cap_percent", 25U);
			if (q0_pct > 100U)
				q0_pct = 100U;
			uint32_t q0_kbps = (uint32_t)(((uint64_t)upload * (uint64_t)q0_pct) / 100ULL);
			if (err == 0 && is_smart && q0_kbps >= 64U) {
				op.queue = 0U;
				op.rate_kbps = q0_kbps;
				rc = zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &op, true);
				if (rc < 0) {
					fprintf(stderr, "sqm-npu-ctl: wan q0 cap %s (%u kbps) failed: %s\n",
						wan_phys, q0_kbps, strerror(-rc));
					err = 1;
				}
			} else if (err == 0) {
				op.op = ZTE_NPU_QOS_OP_CLEAR_SHAPER;
				op.queue = 0U;
				(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &op, true);
			}
		} else {
			op.op = ZTE_NPU_QOS_OP_CLEAR_SHAPER;
			(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &op, true);
			op.queue = 0U;
			(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &op, true);
		}

		if (err == 0) {
			memset(&op, 0, sizeof(op));
			op.version = ZTE_NPU_CTL_VERSION;
			op.op = ZTE_NPU_QOS_OP_SET_SCHED;
			snprintf(op.ifname, sizeof(op.ifname), "%s", wan_phys);
			op.strict_queue = strict_q0 ? 0U : 8U;
			for (int q = 0; q < 8; q++)
				op.weights[q] = is_smart ? weights[q] : 4096U;
			rc = zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &op, true);
			if (rc < 0) {
				fprintf(stderr, "sqm-npu-ctl: wan sched %s failed: %s\n",
				wan_phys, strerror(-rc));
				err = 1;
			}
		}
	}

	/* 2. Stage/configure LAN downstream shapers & Q0..Q7 schedulers */
	char lan_ports[8][16];
	size_t n_lan = 0;
	collect_lan_shaper_ports(wan_phys, &wreq, lan_ports, &n_lan);
	for (size_t i = 0; err == 0 && i < n_lan; i++) {
		struct zte_npu_qos_op_req op;
		memset(&op, 0, sizeof(op));
		op.version = ZTE_NPU_CTL_VERSION;
		snprintf(op.ifname, sizeof(op.ifname), "%.15s", lan_ports[i]);
		op.queue = 8U;
		if (download > 0) {
			op.op = ZTE_NPU_QOS_OP_SET_SHAPER;
			op.rate_kbps = download;
			rc = zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &op, true);
			if (rc < 0) {
				fprintf(stderr, "sqm-npu-ctl: lan shaper %s (%u kbps) failed: %s\n",
					lan_ports[i], download, strerror(-rc));
				err = 1;
				break;
			}
		} else {
			op.op = ZTE_NPU_QOS_OP_CLEAR_SHAPER;
			(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &op, true);
		}

		memset(&op, 0, sizeof(op));
		op.version = ZTE_NPU_CTL_VERSION;
		op.op = ZTE_NPU_QOS_OP_SET_SCHED;
		snprintf(op.ifname, sizeof(op.ifname), "%.15s", lan_ports[i]);
		op.strict_queue = strict_q0 ? 0U : 8U;
		for (int q = 0; q < 8; q++)
			op.weights[q] = is_smart ? weights[q] : 4096U;
		rc = zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &op, true);
		if (rc < 0) {
			fprintf(stderr, "sqm-npu-ctl: lan sched %s failed: %s\n",
				lan_ports[i], strerror(-rc));
			err = 1;
			break;
		}
	}

	/* 3. Stage OAF rules, whitelist & MAC time-window rules into kernel BEFORE enabling nf_sqm */
	struct tm lt;
	int tz_min = local_tz_offset_minutes(&lt);
	struct parsed_mac_pol pols[ZTE_NPU_SQM_MAX_MPOL_BATCH];
	size_t npol = collect_uci_mac_policies(&doc, lt.tm_wday,
					       lt.tm_hour * 60 + lt.tm_min,
					       pols, ZTE_NPU_SQM_MAX_MPOL_BATCH);
	struct eff_mac_pol eff[ZTE_NPU_SQM_MAX_MPOL_BATCH];
	bool has_block = false;
	size_t neff = dedup_effective_mac_policies(pols, npol, eff, &has_block);

	const char *sens_s = zc_uci_get(wan, "sensitivity", "medium");
	uint32_t sens = !strcasecmp(sens_s, "high") ? 2U :
			(!strcasecmp(sens_s, "conservative") ? 0U : 1U);
	const char *ds_s = zc_uci_get(wan, "ds_bt_mode", "auto");
	uint32_t ds_mode = !strcasecmp(ds_s, "off") ? 0U :
			   !strcasecmp(ds_s, "police") ? 1U :
			   !strcasecmp(ds_s, "software") ? 2U : 3U;
	uint32_t ds_bt_pct = zc_uci_get_u32(wan, "ds_bt_percent", 65U);
	if (ds_bt_pct > 100U)
		ds_bt_pct = 100U;
	uint32_t ds_bulk_pct = zc_uci_get_u32(wan, "ds_bulk_percent", 85U);
	if (ds_bulk_pct > 100U)
		ds_bulk_pct = 100U;
	uint32_t ds_bt_kbps = (download > 0 && (ds_mode == 1U || ds_mode == 3U)) ?
			      (uint32_t)(((uint64_t)download * (uint64_t)ds_bt_pct) / 100ULL) : 0U;
	if (ds_bt_kbps > 0 && ds_bt_kbps < 64U)
		ds_bt_kbps = 64U;
	uint32_t ds_bulk_kbps = (download > 0 && ds_bulk_pct > 0U && ds_bulk_pct < 100U) ?
				(uint32_t)(((uint64_t)download * (uint64_t)ds_bulk_pct) / 100ULL) : 0U;
	if (ds_bulk_kbps > 0 && ds_bulk_kbps < 128U)
		ds_bulk_kbps = 128U;

	struct zc_buf kcmd, dns_buf;
	zc_buf_init(&kcmd, 8192);
	zc_buf_init(&dns_buf, 4096);

	bool en_oaf = is_smart && zc_uci_get_bool(wan, "enable_oaf_sigs", true);
	bool en_cust = is_smart && zc_uci_get_bool(wan, "enable_custom_oaf", true);
	bool en_dns = is_smart && zc_uci_get_bool(wan, "enable_dns_sets", true);
	int oaf_rc = 0;

	if (err == 0) {
		const char *safe_wan_l3 = (wan_l3[0] && (strcmp(wan_l3, "auto") == 0 ||
					   zc_valid_ifname(wan_l3))) ? wan_l3 : "auto";
		zc_buf_printf(&kcmd,
			      "config wan_dev=%s enabled=%u sensitivity=%u obs_pkts=%u "
			      "bw_up_kbps=%u bw_down_kbps=%u tz_offset_min=%d "
			      "ds_bt_mode=%u ds_bt_rate_kbps=%u ds_bulk_rate_kbps=%u "
			      "elephant_mb=%u port_ttl=%u p2p_ttl=%u trust_dscp=%u "
			      "wash_dscp_up=%u wash_dscp_down=%u udp_game_max_pps=%u "
			      "ack_demote_ratio=%u\nwhitelist clear\nmac-policy clear\n",
			      safe_wan_l3,
			      0U,
			      sens,
			      zc_uci_get_u32(wan, "obs_pkts", 12U),
			      upload, download, tz_min,
			      ds_mode, ds_bt_kbps, ds_bulk_kbps,
			      zc_uci_get_u32(wan, "elephant_mb", 24U),
			      zc_uci_get_u32(wan, "port_ttl", 300U),
			      zc_uci_get_u32(wan, "p2p_ttl", 180U),
			      zc_uci_get_u32(wan, "trust_dscp", 1U),
			      zc_uci_get_bool(wan, "wash_dscp_up", true) ? 1U : 0U,
			      zc_uci_get_bool(wan, "wash_dscp_down", false) ? 1U : 0U,
			      zc_uci_get_u32(wan, "udp_game_max_pps", 450U),
			      zc_uci_get_u32(wan, "ack_demote_ratio", 20U));

		for (const struct zc_uci_opt *o = wan->opts; o; o = o->next) {
			if (!strcmp(o->key, "whitelist_ip") && o->val && *o->val) {
				if (!zc_valid_ip_or_cidr(o->val, true)) {
					fprintf(stderr,
						"sqm-npu-ctl: skipping invalid whitelist_ip '%s'\n",
						o->val);
					continue;
				}
				zc_buf_printf(&kcmd, "whitelist add %s\n", o->val);
			}
		}

		for (size_t i = 0; i < npol; i++) {
			if (!is_smart && pols[i].action != 1U)
				continue;
			emit_kernel_mac_policy_line(&kcmd, &pols[i]);
		}
		if (is_smart)
			emit_kernel_app_limits(&doc, &kcmd);
		else
			zc_buf_puts(&kcmd, "flow-cap clear-l7\n");

		struct zc_buf oaf_cmd;
		zc_buf_init(&oaf_cmd, 4096);
		oaf_rc = zc_oaf_build_sqm_cmds(NULL, en_oaf, NULL, en_cust,
					       &oaf_cmd, &dns_buf, NULL);
		if (oaf_rc < 0) {
			fprintf(stderr,
				"sqm-npu-ctl: OAF rule build failed (%s), preserving active kernel DPI rules\n",
				strerror(-oaf_rc));
			err = 1;
		} else if (oaf_cmd.len > 0) {
			zc_buf_putn(&kcmd, oaf_cmd.data, oaf_cmd.len);
		}
		if (oaf_cmd.data)
			zc_secure_zero(oaf_cmd.data, oaf_cmd.len);
		zc_buf_free(&oaf_cmd);

		if (err == 0 && kcmd.oom) {
			fprintf(stderr, "sqm-npu-ctl: kernel sqm command buffer OOM\n");
			err = 1;
		} else if (err == 0) {
			rc = zc_npu_sqm_cmd(kcmd.data, kcmd.len);
			if (rc < 0) {
				fprintf(stderr, "sqm-npu-ctl: kernel sqm config failed: %s\n",
					strerror(-rc));
				err = 1;
			}
		}
	}
	if (kcmd.data)
		zc_secure_zero(kcmd.data, kcmd.len);
	zc_buf_free(&kcmd);

	/* 4. Single-transaction atomic `nft -f -` (table + MAC/IP sets in ONE netlink batch) */
	char rel_gf[384], rel_hf[384], rel_dir[384];
	const char *gf_path = zc_rel_path(MAC_GUARD_FLAG_PATH, rel_gf, sizeof(rel_gf));
	const char *hf_path = zc_rel_path(SQM_HIST_FLAG_PATH, rel_hf, sizeof(rel_hf));
	(void)mkdir(zc_rel_path("/var/run", rel_dir, sizeof(rel_dir)), 0755);

	bool hist_enabled = true;
	uint32_t hist_flush_min = 360U, hist_retain_days = 30U;
	sqm_hist_load_uci_cfg(&doc, &hist_enabled, &hist_flush_min, &hist_retain_days);

	if (err == 0 && (is_smart || has_block || npol > 0U)) {
		struct arp_entry *arps = has_block ? calloc(128, sizeof(*arps)) : NULL;
		size_t narp = arps ? load_arp_table(arps, 128) : 0U;
		struct lease_entry *leases = has_block ? calloc(128, sizeof(*leases)) : NULL;
		size_t nlease = leases ? load_dhcp_leases(leases, 128) : 0U;
		struct arp_entry *neigh6 = has_block ? calloc(128, sizeof(*neigh6)) : NULL;
		size_t nneigh6 = neigh6 ? load_ipv6_neigh(neigh6, 128) : 0U;
		uint64_t nh_sum = 0ULL, nh_xor = 0ULL;
		if (has_block)
			compute_blocked_neigh_sig(eff, neff, arps, narp, leases, nlease,
						  neigh6, nneigh6, &nh_sum, &nh_xor);

		struct zc_buf nb;
		zc_buf_init(&nb, 4096);
		build_nft_table(&doc, wan, is_smart, eff, neff,
				arps, narp, leases, nlease, neigh6, nneigh6, &nb);
		if (nb.oom) {
			fprintf(stderr, "sqm-npu-ctl: nft buffer OOM\n");
			err = 1;
		} else if (zc_root_prefix()[0] || access("/usr/sbin/nft", X_OK) == 0) {
			char *nav[] = { "/usr/sbin/nft", "-f", "-", NULL };
			rc = zc_exec_pipe_stdin(nav, nb.data, nb.len);
			if (rc < 0) {
				fprintf(stderr, "sqm-npu-ctl: nft apply failed: %s\n",
					strerror(-rc));
				err = 1;
			}
		}
		zc_buf_free(&nb);

		if (err == 0) {
			struct zc_buf sig_buf;
			zc_buf_init(&sig_buf, 512);
			zc_buf_printf(&sig_buf, "tz=%d;nh=%016llx_%016llx;",
				      tz_min,
				      (unsigned long long)nh_sum,
				      (unsigned long long)nh_xor);
			for (size_t i = 0; i < neff; i++) {
				char ms[20];
				format_mac_str(eff[i].mac, ms);
				zc_buf_printf(&sig_buf, "%s:%u:%u:%u:%u:%u;",
					      ms, (unsigned int)eff[i].act,
					      eff[i].up_k, eff[i].dn_k,
					      eff[i].no_quic ? 1U : 0U,
					      eff[i].no_doh ? 1U : 0U);
			}
			for (size_t i = 0; i < npol; i++) {
				char ms[20];
				format_mac_str(pols[i].mac, ms);
				zc_buf_printf(&sig_buf, "r%zu=%s:%u:%x:%u:%u:%x:%u:%u:%u:%u:%x;",
					      i, ms, (unsigned int)pols[i].action,
					      (unsigned int)pols[i].days_mask,
					      (unsigned int)pols[i].start_min,
					      (unsigned int)pols[i].end_min,
					      (unsigned int)pols[i].cat_mask,
					      (unsigned int)pols[i].app_ids[0],
					      pols[i].quota_min, pols[i].quota_mb,
					      (unsigned int)pols[i].target_q,
					      (unsigned int)pols[i].flags);
			}
			save_mac_guard_sig_file(&sig_buf);
			zc_buf_free(&sig_buf);
		}

		free(arps);
		free(leases);
		free(neigh6);
	} else if (err == 0) {
		(void)unlink(gf_path);
		(void)unlink(hf_path);
		if (zc_root_prefix()[0] || access("/usr/sbin/nft", X_OK) == 0) {
			const char *del_nft = "table inet zte_sqm\ndelete table inet zte_sqm\n";
			char *nav[] = { "/usr/sbin/nft", "-f", "-", NULL };
			(void)zc_exec_pipe_stdin(nav, del_nft, strlen(del_nft));
		}
	}

	/* 5. Activate NPU hardware SQM + PLCR-4K + PPU hooks and nf_sqm enabled=1 */
	if (err == 0) {
		struct zte_npu_qos_op_req fl = {
			.version = ZTE_NPU_CTL_VERSION,
			.op = ZTE_NPU_QOS_OP_SET_FLAGS,
			.flags_mask = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED,
			.flags_val = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED,
		};
		rc = zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &fl, true);
		if (rc < 0) {
			fprintf(stderr, "sqm-npu-ctl: enable qos flags failed: %s\n", strerror(-rc));
			err = 1;
		} else if (is_smart) {
			rc = zc_npu_sqm_cmd("enable 1\n", 9U);
			if (rc < 0) {
				fprintf(stderr, "sqm-npu-ctl: enable nf_sqm failed: %s\n", strerror(-rc));
				err = 1;
				if (!was_sqm_enabled) {
					fl.flags_val = 0U;
					(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &fl, true);
				}
			}
		}
	}

	/* 6. Re-apply persistent MAC host limits & MAC policers AFTER SQM activation */
	if (err == 0) {
		reapply_saved_host_limits(&doc);
		if (is_smart || npol > 0U)
			(void)sync_mac_policy_collect_and_apply_policers(&doc, eff, neff);
		else
			reconcile_orphan_mac_policers(&doc, NULL, 0);
	}

	if (err != 0 && !was_sqm_enabled) {
		/* Abort cleanly into pass-through if initial apply failed midway */
		(void)cmd_stop_policy();
		zc_buf_free(&dns_buf);
		zc_uci_free(&doc);
		return err;
	}

	/* Decoupled dnsmasq nftset sync & runtime flags after atomic nft + SQM activation */
	if (err == 0) {
		if (is_smart && oaf_rc == 0)
			sync_dnsmasq_sets(en_dns, &dns_buf);
		else if (!is_smart)
			sync_dnsmasq_sets(false, NULL);

		if ((is_smart || has_block) && npol > 0U) {
			FILE *gf = fopen(gf_path, "w");
			if (gf) {
				fprintf(gf, "%zu\n", npol);
				fclose(gf);
			}
		} else {
			(void)unlink(gf_path);
		}
		if (is_smart && hist_enabled) {
			FILE *hf = fopen(hf_path, "w");
			if (hf) {
				fprintf(hf, "%u %u\n",
					(unsigned int)hist_flush_min,
					(unsigned int)hist_retain_days);
				fclose(hf);
			}
		} else {
			(void)unlink(hf_path);
		}
	}
	zc_buf_free(&dns_buf);

	/* 7. Write autorate supervisor parameters if autorate is enabled */
	char rel_ar[384];
	const char *ar_path = zc_rel_path(AUTORATE_ARGS_PATH, rel_ar, sizeof(rel_ar));
	if (is_smart && zc_uci_get_bool(wan, "autorate", false) &&
	    (upload > 0 || download > 0)) {
		char lan_csv[160] = "";
		for (size_t i = 0; i < n_lan; i++) {
			if (!zc_valid_ifname(lan_ports[i]))
				continue;
			if (lan_csv[0])
				strncat(lan_csv, ",", sizeof(lan_csv) - strlen(lan_csv) - 1U);
			strncat(lan_csv, lan_ports[i], sizeof(lan_csv) - strlen(lan_csv) - 1U);
		}
		const char *raw_refl = zc_uci_get(wan, "autorate_reflectors",
						  "223.5.5.5 119.29.29.29 114.114.114.114");
		char refl_work[256], refl_clean[256] = "";
		snprintf(refl_work, sizeof(refl_work), "%s", raw_refl ? raw_refl : "");
		char *rsave = NULL;
		size_t rcnt = 0U, rlen = 0U;
		for (char *rt = strtok_r(refl_work, " \t\r\n,;", &rsave);
		     rt && rcnt < 8U;
		     rt = strtok_r(NULL, " \t\r\n,;", &rsave)) {
			if (!zc_valid_ip_or_cidr(rt, false))
				continue;
			size_t tl = strlen(rt);
			if (rlen + (rcnt > 0U ? 1U : 0U) + tl + 1U >= sizeof(refl_clean))
				break;
			if (rcnt > 0U)
				refl_clean[rlen++] = ' ';
			memcpy(refl_clean + rlen, rt, tl);
			rlen += tl;
			refl_clean[rlen] = '\0';
			rcnt++;
		}
		if (rcnt == 0U)
			snprintf(refl_clean, sizeof(refl_clean),
				 "223.5.5.5 119.29.29.29 114.114.114.114");

		uint32_t min_pct = zc_uci_get_u32(wan, "autorate_min_pct", 35U);
		uint32_t max_pct = zc_uci_get_u32(wan, "autorate_max_pct", 105U);
		if (min_pct < 10U)
			min_pct = 10U;
		if (min_pct > 100U)
			min_pct = 100U;
		if (max_pct < 10U)
			max_pct = 10U;
		if (max_pct > 120U)
			max_pct = 120U;
		if (min_pct > max_pct)
			min_pct = max_pct;

		const char *safe_wan_phys = (upload > 0 && wan_phys[0] &&
					     zc_valid_ifname(wan_phys)) ?
					    wan_phys : "none";
			uint32_t ar_q0_pct = zc_uci_get_u32(wan, "q0_cap_percent", 25U);
			if (ar_q0_pct > 100U)
				ar_q0_pct = 100U;
		FILE *af = fopen(ar_path, "w");
		if (af) {
			fprintf(af, "%s\n%s\n%u\n%u\n%s\n%u\n%u\n%u\n%u\n%u\n%u\n%u\n%u\n",
				safe_wan_phys,
				(download > 0 && lan_csv[0]) ? lan_csv : "none",
				upload, download,
				refl_clean,
				zc_uci_get_u32(wan, "autorate_inc_ms", 5U),
				zc_uci_get_u32(wan, "autorate_dec_ms", 12U),
				min_pct,
				max_pct,
				ds_mode, ds_bt_pct, ds_bulk_pct, ar_q0_pct);
			fclose(af);
		}
	} else {
		(void)unlink(ar_path);
	}

	zc_uci_free(&doc);

	if (notify_procd && !zc_root_prefix()[0] &&
	    access("/etc/init.d/sqm-npu", X_OK) == 0) {
		char *av[] = { "/etc/init.d/sqm-npu", "reload", NULL };
		struct zc_buf dummy;
		zc_buf_init(&dummy, 64);
		setenv("SQM_NPU_SKIP_APPLY", "1", 1);
		(void)zc_exec_capture(av, &dummy);
		unsetenv("SQM_NPU_SKIP_APPLY");
		zc_buf_free(&dummy);
	}
	return err;
}

static int cmd_set_weights(int argc, char **argv)
{
	uint32_t w[8];
	bool strict = false;

	if (argc < 10 || argc > 11) {
		fprintf(stderr, "Usage: sqm-npu-ctl set-weights W0..W7 [0|1]\n");
		return 2;
	}
	for (int i = 0; i < 8; i++) {
		if (!zc_parse_u32_strict(argv[2 + i], 1U, 262143U, &w[i])) {
			fprintf(stderr, "sqm-npu-ctl: invalid weight '%s'\n", argv[2 + i]);
			return 2;
		}
	}
	if (argc == 11) {
		uint32_t sv = 0U;
		if (!zc_parse_u32_strict(argv[10], 0U, 1U, &sv)) {
			fprintf(stderr, "sqm-npu-ctl: invalid strict flag '%s'\n", argv[10]);
			return 2;
		}
		strict = (sv != 0U);
	}

	if (!zc_root_prefix()[0] && access("/sbin/uci", X_OK) == 0) {
		char w_cmd[160], s_cmd[64];
		int nw = snprintf(w_cmd, sizeof(w_cmd),
				  "set sqm-npu.wan.wan_weights='%u %u %u %u %u %u %u %u'",
				  w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
		int ns = snprintf(s_cmd, sizeof(s_cmd),
				  "set sqm-npu.wan.strict_q0='%u'", strict ? 1U : 0U);
		if (nw < 0 || (size_t)nw >= sizeof(w_cmd) ||
		    ns < 0 || (size_t)ns >= sizeof(s_cmd))
			return 1;
		const char *cmds[] = { w_cmd, s_cmd, "commit sqm-npu" };
		(void)zc_uci_run_batch(cmds, 3);
	}

	struct zte_npu_qos_status *qst = calloc(1, sizeof(*qst));
	if (!qst)
		return 1;
	qst->version = ZTE_NPU_CTL_VERSION;
	if (zc_npu_ctl_call(ZTE_NPU_CTL_IOC_GET_QOS_STATUS, qst, false) == 0) {
		for (uint32_t i = 0; i < qst->sched_count && i < ZTE_NPU_QOS_MAX_SCHEDS; i++) {
			struct zte_npu_qos_op_req op;
			memset(&op, 0, sizeof(op));
			op.version = ZTE_NPU_CTL_VERSION;
			op.op = ZTE_NPU_QOS_OP_SET_SCHED;
			int ni = snprintf(op.ifname, sizeof(op.ifname), "%s", qst->scheds[i].ifname);
			if (ni <= 0 || (size_t)ni >= sizeof(op.ifname))
				continue;
			op.strict_queue = strict ? 0U : 8U;
			memcpy(op.weights, w, sizeof(w));
			(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &op, true);
		}
	}
	free(qst);
	return 0;
}

static int cmd_flow_limit(int argc, char **argv)
{
	char cmd[320];
	int n = 0;

	if (argc < 3)
		return 2;
	if (!strcmp(argv[2], "clear")) {
		n = snprintf(cmd, sizeof(cmd), "flow-cap clear\n");
	} else if (!strcmp(argv[2], "del") && argc >= 4) {
		uint32_t id = 0U;
		if (!zc_parse_u32_strict(argv[3], 1U, ZTE_NPU_SQM_MAX_FCAP_BATCH, &id)) {
			fprintf(stderr, "sqm-npu-ctl: invalid flow-limit id '%s'\n", argv[3]);
			return 1;
		}
		n = snprintf(cmd, sizeof(cmd), "flow-cap del %u\n", id);
	} else if (!strcmp(argv[2], "set") && argc >= 11) {
		const char *scope_s = argv[3];
		const char *proto_s = argv[4];
		const char *lip_s = argv[5];
		const char *lp_s = argv[6];
		const char *pip_s = argv[7];
		const char *pp_s = argv[8];
		const char *up_s = argv[9];
		const char *dn_s = argv[10];
		const char *ttl_s = (argc >= 12) ? argv[11] : "1800";
		int l_af = 0, p_af = 0;
		uint32_t lp = 0U, pp = 0U, up_k = 0U, dn_k = 0U, ttl_v = 0U;

		if (strcmp(scope_s, "flow") != 0 && strcmp(scope_s, "group") != 0)
			return 1;
		if (strcmp(proto_s, "tcp") != 0 && strcmp(proto_s, "udp") != 0 &&
		    strcmp(proto_s, "any") != 0)
			return 1;
		if (!zc_valid_ip_or_cidr_ex(lip_s, true, true, &l_af))
			return 1;
		if (strcmp(lp_s, "any") != 0 && strcmp(lp_s, "-") != 0 &&
		    !zc_parse_u32_strict(lp_s, 0U, 65535U, &lp))
			return 1;
		if (strcmp(pip_s, "any") != 0 && strcmp(pip_s, "-") != 0 &&
		    strcmp(pip_s, "0") != 0) {
			if (!zc_valid_ip_or_cidr_ex(pip_s, true, true, &p_af) ||
			    p_af != l_af)
				return 1;
		}
		if (strcmp(pp_s, "any") != 0 && strcmp(pp_s, "-") != 0 &&
		    !zc_parse_u32_strict(pp_s, 0U, 65535U, &pp))
			return 1;
		if (!zc_parse_u32_strict(up_s, 0U, 2500000U, &up_k) ||
		    !zc_parse_u32_strict(dn_s, 0U, 2500000U, &dn_k) ||
		    !zc_parse_u32_strict(ttl_s, 0U, 86400U, &ttl_v))
			return 1;

		n = snprintf(cmd, sizeof(cmd),
			     "flow-cap set %s %s %s %s %s %s %u %u %u\n",
			     scope_s, proto_s, lip_s, lp_s, pip_s, pp_s,
			     up_k, dn_k, ttl_v);
	} else {
		fprintf(stderr, "Usage: sqm-npu-ctl flow-limit <set|del|clear> ...\n");
		return 2;
	}

	if (n < 0 || (size_t)n >= sizeof(cmd))
		return 1;
	int rc = zc_npu_sqm_cmd(cmd, (size_t)n);
	if (rc < 0) {
		fprintf(stderr, "sqm-npu-ctl: flow-limit failed: %s\n", strerror(-rc));
		return 1;
	}
	return 0;
}

static void uci_persist_host_limit(const uint8_t mac[6], const char *ip,
				   uint32_t up_k, uint32_t dn_k)
{
	if (zc_root_prefix()[0] || access("/sbin/uci", X_OK) != 0)
		return;
	char sec_id[24], mac_s[20];
	format_mac_str(mac, mac_s);
	int n0 = snprintf(sec_id, sizeof(sec_id), "hl_%02x%02x%02x%02x%02x%02x",
			  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
	if (n0 < 0 || (size_t)n0 >= sizeof(sec_id))
		return;

	if (up_k == 0 && dn_k == 0) {
		char del_c[64];
		int nd = snprintf(del_c, sizeof(del_c), "delete sqm-npu.%s", sec_id);
		if (nd < 0 || (size_t)nd >= sizeof(del_c))
			return;
		const char *cmds[] = { del_c, "commit sqm-npu" };
		(void)zc_uci_run_batch(cmds, 2);
		return;
	}

	const char *safe_ip = (ip && *ip && zc_valid_ip_or_cidr(ip, false)) ? ip : "";
	char c1[80], c2[80], c3[112], c4[80], c5[80];
	int n1 = snprintf(c1, sizeof(c1), "set sqm-npu.%s=host_limit", sec_id);
	int n2 = snprintf(c2, sizeof(c2), "set sqm-npu.%s.mac='%s'", sec_id, mac_s);
	int n3 = snprintf(c3, sizeof(c3), "set sqm-npu.%s.ip='%s'", sec_id, safe_ip);
	int n4 = snprintf(c4, sizeof(c4), "set sqm-npu.%s.up_kbps='%u'", sec_id, up_k);
	int n5 = snprintf(c5, sizeof(c5), "set sqm-npu.%s.down_kbps='%u'", sec_id, dn_k);
	if (n1 < 0 || (size_t)n1 >= sizeof(c1) ||
	    n2 < 0 || (size_t)n2 >= sizeof(c2) ||
	    n3 < 0 || (size_t)n3 >= sizeof(c3) ||
	    n4 < 0 || (size_t)n4 >= sizeof(c4) ||
	    n5 < 0 || (size_t)n5 >= sizeof(c5))
		return;
	const char *cmds[] = { c1, c2, c3, c4, c5, "commit sqm-npu" };
	(void)zc_uci_run_batch(cmds, 6);
}

static int cmd_host_limit(int argc, char **argv)
{
	if (argc < 3)
		return 2;

	if (!strcmp(argv[2], "clear")) {
		struct zte_npu_clients_resp *resp = calloc(1, sizeof(*resp));
		if (!resp)
			return 1;
		char del_bufs[96][64];
		const char *batch_cmds[98];
		size_t nbatch = 0;

		resp->version = ZTE_NPU_CTL_VERSION;
		if (zc_npu_ctl_call(ZTE_NPU_CTL_IOC_GET_CLIENTS, resp, false) == 0) {
			for (uint32_t i = 0; i < resp->count && i < ZTE_NPU_CTL_MAX_CLIENTS; i++) {
				struct zte_npu_client_req req;
				memset(&req, 0, sizeof(req));
				memcpy(req.mac, resp->entries[i].mac, 6);
				(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_SET_CLIENT, &req, true);
				if (nbatch < 96U) {
					int nd = snprintf(del_bufs[nbatch], sizeof(del_bufs[0]),
							  "delete sqm-npu.hl_%02x%02x%02x%02x%02x%02x",
							  req.mac[0], req.mac[1], req.mac[2],
							  req.mac[3], req.mac[4], req.mac[5]);
					if (nd > 0 && (size_t)nd < sizeof(del_bufs[0])) {
						batch_cmds[nbatch] = del_bufs[nbatch];
						nbatch++;
					}
				}
			}
		}
		struct zc_uci_doc doc;
		if (zc_uci_load(SQM_UCI_PATH, &doc) == 0) {
			for (const struct zc_uci_sec *s = doc.secs; s && nbatch < 96U; s = s->next) {
				if (strcmp(s->type, "host_limit") != 0 || !s->name || !*s->name)
					continue;
				if (!zc_valid_token_no_ctrl(s->name, 32U))
					continue;
				int nd = snprintf(del_bufs[nbatch], sizeof(del_bufs[0]),
						  "delete sqm-npu.%s", s->name);
				if (nd > 0 && (size_t)nd < sizeof(del_bufs[0])) {
					batch_cmds[nbatch] = del_bufs[nbatch];
					nbatch++;
				}
			}
			zc_uci_free(&doc);
		}
		if (nbatch > 0U) {
			batch_cmds[nbatch++] = "commit sqm-npu";
			(void)zc_uci_run_batch(batch_cmds, nbatch);
		}
		free(resp);
		return 0;
	}

	if (!strcmp(argv[2], "del") && argc >= 4) {
		uint8_t mac[6];
		char ip_s[64];
		if (!resolve_mac_or_ip(argv[3], mac, ip_s)) {
			fprintf(stderr, "sqm-npu-ctl: cannot resolve MAC for '%s'\n", argv[3]);
			return 1;
		}
		struct zte_npu_client_req req;
		memset(&req, 0, sizeof(req));
		memcpy(req.mac, mac, 6);
		int rc = zc_npu_ctl_call(ZTE_NPU_CTL_IOC_SET_CLIENT, &req, true);
		uci_persist_host_limit(mac, ip_s, 0, 0);
		return (rc == 0 || rc == -ENOENT) ? 0 : 1;
	}

	if (!strcmp(argv[2], "set") && argc >= 6) {
		uint32_t up_k = 0U, dn_k = 0U;
		if (!zc_parse_u32_strict(argv[4], 0U, 10000000U, &up_k) ||
		    !zc_parse_u32_strict(argv[5], 0U, 10000000U, &dn_k)) {
			fprintf(stderr, "sqm-npu-ctl: invalid host-limit rate '%s' '%s'\n",
				argv[4], argv[5]);
			return 1;
		}
		uint8_t mac[6];
		char ip_s[64];
		if (!zc_valid_token_no_ctrl(argv[3], 64U) ||
		    !resolve_mac_or_ip(argv[3], mac, ip_s)) {
			fprintf(stderr, "sqm-npu-ctl: cannot resolve MAC for '%s' in ARP table\n",
				argv[3]);
			return 1;
		}

		if (up_k > 0U || dn_k > 0U) {
			struct zte_npu_qos_op_req fl = {
				.version = ZTE_NPU_CTL_VERSION,
				.op = ZTE_NPU_QOS_OP_SET_FLAGS,
				.flags_mask = ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
				.flags_val = ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
			};
			(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &fl, true);
		}

		struct zte_npu_client_req req;
		memset(&req, 0, sizeof(req));
		memcpy(req.mac, mac, 6);
		req.upload_bps = (uint64_t)up_k * 125ULL;
		req.download_bps = (uint64_t)dn_k * 125ULL;
		int rc = zc_npu_ctl_call(ZTE_NPU_CTL_IOC_SET_CLIENT, &req, true);
		if (rc < 0 && rc != -ENOENT) {
			fprintf(stderr, "sqm-npu-ctl: host-limit set failed: %s\n",
				strerror(-rc));
			return 1;
		}
		uci_persist_host_limit(mac, ip_s, up_k, dn_k);
		return 0;
	}

	fprintf(stderr, "Usage: sqm-npu-ctl host-limit <set|del|clear> ...\n");
	return 2;
}

static bool parse_l7_target_arg(const char *s, uint16_t *app_out, uint8_t *cat_out)
{
	uint32_t v = 0U;

	*app_out = 0U;
	*cat_out = 0U;
	if (!s || !*s)
		return false;
	if (!strncmp(s, "app:", 4)) {
		if (!zc_parse_u32_strict(s + 4, 1U, 65535U, &v))
			return false;
		*app_out = (uint16_t)v;
		return true;
	}
	if (!strncmp(s, "cat:", 4)) {
		if (!zc_parse_u32_strict(s + 4, 1U, 12U, &v))
			return false;
		*cat_out = (uint8_t)v;
		return true;
	}
	if (zc_parse_u32_strict(s, 1U, 65535U, &v)) {
		*app_out = (uint16_t)v;
		return true;
	}
	return false;
}

static void make_app_limit_sec_id(bool has_mac, const uint8_t mac[6],
				  uint16_t app_id, uint8_t cat_id,
				  char out[40])
{
	if (has_mac) {
		if (app_id > 0U)
			snprintf(out, 40U, "al_%02x%02x%02x%02x%02x%02x_a%u",
				 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
				 (unsigned int)app_id);
		else
			snprintf(out, 40U, "al_%02x%02x%02x%02x%02x%02x_c%u",
				 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
				 (unsigned int)cat_id);
	} else {
		if (app_id > 0U)
			snprintf(out, 40U, "al_all_a%u", (unsigned int)app_id);
		else
			snprintf(out, 40U, "al_all_c%u", (unsigned int)cat_id);
	}
}

static void uci_persist_app_limit(bool has_mac, const uint8_t mac[6],
				  uint16_t app_id, uint8_t cat_id,
				  uint32_t up_k, uint32_t dn_k,
				  const char *opt_name)
{
	if (zc_root_prefix()[0] || access("/sbin/uci", X_OK) != 0)
		return;
	char sec_id[40], mac_s[20] = "";
	make_app_limit_sec_id(has_mac, mac, app_id, cat_id, sec_id);
	if (has_mac)
		format_mac_str(mac, mac_s);

	if (up_k == 0U && dn_k == 0U) {
		char del_c[80];
		int nd = snprintf(del_c, sizeof(del_c), "delete sqm-npu.%s", sec_id);
		if (nd > 0 && (size_t)nd < sizeof(del_c)) {
			const char *cmds[] = { del_c, "commit sqm-npu" };
			(void)zc_uci_run_batch(cmds, 2);
		}
		return;
	}

	char safe_nm[48] = "";
	if (opt_name && *opt_name) {
		size_t j = 0;
		for (size_t i = 0; opt_name[i] && j + 1U < sizeof(safe_nm); i++) {
			unsigned char ch = (unsigned char)opt_name[i];
			if (ch < 0x20U || ch == '\'' || ch == '"' || ch == '\\' || ch == '`')
				continue;
			safe_nm[j++] = (char)ch;
		}
		safe_nm[j] = '\0';
	}

	char c1[96], c2[96], c3[96], c4[96], c5[96], c6[96], c7[96], c8[128];
	const char *cmds[9];
	size_t nc = 0;

	snprintf(c1, sizeof(c1), "set sqm-npu.%s=app_limit", sec_id);
	snprintf(c2, sizeof(c2), "set sqm-npu.%s.enabled='1'", sec_id);
	snprintf(c3, sizeof(c3), "set sqm-npu.%s.app_id='%u'", sec_id, (unsigned int)app_id);
	snprintf(c4, sizeof(c4), "set sqm-npu.%s.cat_id='%u'", sec_id, (unsigned int)cat_id);
	snprintf(c5, sizeof(c5), "set sqm-npu.%s.mac='%s'", sec_id, mac_s);
	snprintf(c6, sizeof(c6), "set sqm-npu.%s.up_kbps='%u'", sec_id, up_k);
	snprintf(c7, sizeof(c7), "set sqm-npu.%s.down_kbps='%u'", sec_id, dn_k);
	cmds[nc++] = c1; cmds[nc++] = c2; cmds[nc++] = c3; cmds[nc++] = c4;
	cmds[nc++] = c5; cmds[nc++] = c6; cmds[nc++] = c7;
	if (safe_nm[0]) {
		snprintf(c8, sizeof(c8), "set sqm-npu.%s.name='%s'", sec_id, safe_nm);
		cmds[nc++] = c8;
	}
	cmds[nc++] = "commit sqm-npu";
	(void)zc_uci_run_batch(cmds, nc);
}

static int cmd_app_limit(int argc, char **argv)
{
	if (argc < 3)
		return 2;

	if (!strcmp(argv[2], "list")) {
		struct zc_oaf_catalog app_cat;
		struct zte_npu_sqm_snap_req *snap = calloc(1, sizeof(*snap));
		struct zte_npu_sqm_flow_cap_entry *fcaps = calloc(256U, sizeof(*fcaps));
		struct zc_buf jb;

		(void)zc_oaf_catalog_load_tmpfs(&app_cat);
		if (snap && fcaps) {
			snap->version = ZTE_NPU_CTL_VERSION;
			snap->max_flow_caps = 256U;
			snap->flow_caps_ptr = (uint64_t)(uintptr_t)fcaps;
			(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_SQM_SNAP, snap, false);
		}
		zc_buf_init(&jb, 2048);
		append_app_limits_json(&jb, &app_cat, NULL, fcaps,
				       snap ? snap->out_flow_caps : 0U);
		zc_buf_puts(&jb, "\n");
		if (!jb.oom && jb.data)
			fputs(jb.data, stdout);
		zc_buf_free(&jb);
		zc_oaf_catalog_free(&app_cat);
		free(snap);
		free(fcaps);
		return 0;
	}

	if (!strcmp(argv[2], "clear")) {
		(void)zc_npu_sqm_cmd("flow-cap clear-l7\n", 18U);
		if (!zc_root_prefix()[0] && access("/sbin/uci", X_OK) == 0) {
			struct zc_uci_doc doc;
			char del_bufs[128][64];
			const char *batch_cmds[130];
			size_t nbatch = 0;

			if (zc_uci_load(SQM_UCI_PATH, &doc) == 0) {
				for (const struct zc_uci_sec *s = doc.secs;
				     s && nbatch < 128U; s = s->next) {
					if (strcmp(s->type, "app_limit") != 0 ||
					    !s->name || !*s->name ||
					    !zc_valid_token_no_ctrl(s->name, 38U))
						continue;
					snprintf(del_bufs[nbatch], sizeof(del_bufs[0]),
						 "delete sqm-npu.%s", s->name);
					batch_cmds[nbatch] = del_bufs[nbatch];
					nbatch++;
				}
				zc_uci_free(&doc);
			}
			if (nbatch > 0U) {
				batch_cmds[nbatch++] = "commit sqm-npu";
				(void)zc_uci_run_batch(batch_cmds, nbatch);
			}
		}
		return 0;
	}

	if (!strcmp(argv[2], "del") && argc >= 4) {
		uint16_t app_id = 0U;
		uint8_t cat_id = 0U, mac[6] = { 0 };
		bool has_mac = false;

		if (!parse_l7_target_arg(argv[3], &app_id, &cat_id))
			return 1;
		if (argc >= 5 && argv[4][0] && strcasecmp(argv[4], "any") != 0 &&
		    strcmp(argv[4], "*") != 0 && strcmp(argv[4], "-") != 0) {
			char ip_tmp[64];
			if (!resolve_mac_or_ip(argv[4], mac, ip_tmp))
				return 1;
			has_mac = true;
		}
		char lip[28], tag[24], cmd[160];
		if (has_mac) {
			char ms[20];
			format_mac_str(mac, ms);
			snprintf(lip, sizeof(lip), "mac:%s", ms);
		} else {
			snprintf(lip, sizeof(lip), "any");
		}
		if (app_id > 0U)
			snprintf(tag, sizeof(tag), "app:%u", (unsigned int)app_id);
		else
			snprintf(tag, sizeof(tag), "cat:%u", (unsigned int)cat_id);
		int n = snprintf(cmd, sizeof(cmd),
				 "flow-cap set group any %s any any any 0 0 0 %s\n",
				 lip, tag);
		if (n > 0 && (size_t)n < sizeof(cmd))
			(void)zc_npu_sqm_cmd(cmd, (size_t)n);
		uci_persist_app_limit(has_mac, mac, app_id, cat_id, 0U, 0U, NULL);
		return 0;
	}

	if (!strcmp(argv[2], "set") && argc >= 7) {
		uint16_t app_id = 0U;
		uint8_t cat_id = 0U, mac[6] = { 0 };
		bool has_mac = false;
		uint32_t up_k = 0U, dn_k = 0U;

		if (!parse_l7_target_arg(argv[3], &app_id, &cat_id))
			return 1;
		if (strcasecmp(argv[4], "any") != 0 && strcmp(argv[4], "*") != 0 &&
		    strcmp(argv[4], "-") != 0) {
			char ip_tmp[64];
			if (!resolve_mac_or_ip(argv[4], mac, ip_tmp)) {
				fprintf(stderr, "sqm-npu-ctl: invalid MAC/IP '%s'\n", argv[4]);
				return 1;
			}
			has_mac = true;
		}
		if (!zc_parse_u32_strict(argv[5], 0U, 2500000U, &up_k) ||
		    !zc_parse_u32_strict(argv[6], 0U, 2500000U, &dn_k))
			return 1;

		char lip[28], tag[24], cmd[160];
		if (has_mac) {
			char ms[20];
			format_mac_str(mac, ms);
			snprintf(lip, sizeof(lip), "mac:%s", ms);
		} else {
			snprintf(lip, sizeof(lip), "any");
		}
		if (app_id > 0U)
			snprintf(tag, sizeof(tag), "app:%u", (unsigned int)app_id);
		else
			snprintf(tag, sizeof(tag), "cat:%u", (unsigned int)cat_id);

		/* Ensure NPU SQM + Police hardware flags are active when setting an L7 cap */
		if (up_k > 0U || dn_k > 0U) {
			struct zte_npu_qos_op_req fl = {
				.version = ZTE_NPU_CTL_VERSION,
				.op = ZTE_NPU_QOS_OP_SET_FLAGS,
				.flags_mask = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED,
				.flags_val = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED,
			};
			(void)zc_npu_ctl_call(ZTE_NPU_CTL_IOC_QOS_OP, &fl, true);
		}

		int n = snprintf(cmd, sizeof(cmd),
				 "flow-cap set group any %s any any any %u %u 0 %s\n",
				 lip, up_k, dn_k, tag);
		if (n < 0 || (size_t)n >= sizeof(cmd))
			return 1;
		int rc = zc_npu_sqm_cmd(cmd, (size_t)n);
		if (rc < 0) {
			fprintf(stderr, "sqm-npu-ctl: app-limit set failed: %s\n",
				strerror(-rc));
			return 1;
		}
		uci_persist_app_limit(has_mac, mac, app_id, cat_id, up_k, dn_k,
				      (argc >= 8) ? argv[7] : NULL);
		return 0;
	}

	fprintf(stderr, "Usage: sqm-npu-ctl app-limit <set|del|clear|list> ...\n");
	return 2;
}

int sqm_npu_ctl_main(int argc, char **argv)
{
	const char *sub = (argc >= 2) ? argv[1] : "status";

	if (!strcmp(sub, "status"))
		return cmd_status_json();
	if (!strcmp(sub, "mac-snap"))
		return cmd_mac_snap_json(argc, argv);
	if (!strcmp(sub, "mac-clear"))
		return cmd_mac_clear(argc, argv);
	if (!strcmp(sub, "hist-flush")) {
		bool force = false, quiet = false, if_active = false;
		for (int i = 2; i < argc; i++) {
			if (!strcmp(argv[i], "--force"))
				force = true;
			else if (!strcmp(argv[i], "--quiet"))
				quiet = true;
			else if (!strcmp(argv[i], "--if-active"))
				if_active = true;
		}
		return cmd_hist_flush(force, !quiet, if_active);
	}
	if (!strcmp(sub, "hist-clear"))
		return cmd_hist_clear(argc, argv);
	if (!strcmp(sub, "sync-mac-policy"))
		return sync_mac_policy_runtime(NULL, argc >= 3 && !strcmp(argv[2], "--force"));
	if (!strcmp(sub, "connections"))
		return cmd_connections_json();
	if (!strcmp(sub, "apply"))
		return cmd_apply_policy(true);
	if (!strcmp(sub, "start") || !strcmp(sub, "reload"))
		return cmd_apply_policy(false);
	if (!strcmp(sub, "stop"))
		return cmd_stop_policy();
	if (!strcmp(sub, "oaf-reload"))
		return cmd_oaf_reload();
	if (!strcmp(sub, "set-weights"))
		return cmd_set_weights(argc, argv);
	if (!strcmp(sub, "flow-limit"))
		return cmd_flow_limit(argc, argv);
	if (!strcmp(sub, "app-limit"))
		return cmd_app_limit(argc, argv);
	if (!strcmp(sub, "host-limit"))
		return cmd_host_limit(argc, argv);
	if (!strcmp(sub, "unlearn")) {
		const char *target = (argc >= 3) ? argv[2] : "all";
		if (strcmp(target, "all") != 0 && !zc_valid_ip_or_cidr(target, false)) {
			fprintf(stderr, "sqm-npu-ctl: invalid unlearn target '%s'\n", target);
			return 1;
		}
		char cmd[128];
		int n = snprintf(cmd, sizeof(cmd), "unlearn %s\n", target);
		if (n < 0 || (size_t)n >= sizeof(cmd))
			return 1;
		return zc_npu_sqm_cmd(cmd, (size_t)n) == 0 ? 0 : 1;
	}
	if (!strcmp(sub, "whitelist-add") && argc >= 3) {
		char cmd[128];
		if (!zc_valid_ip_or_cidr(argv[2], true)) {
			fprintf(stderr, "sqm-npu-ctl: invalid whitelist entry '%s'\n", argv[2]);
			return 1;
		}
		int n = snprintf(cmd, sizeof(cmd), "whitelist add %s\n", argv[2]);
		if (n < 0 || (size_t)n >= sizeof(cmd))
			return 1;
		if (zc_npu_sqm_cmd(cmd, (size_t)n) != 0)
			return 1;
		if (!zc_root_prefix()[0] && access("/sbin/uci", X_OK) == 0) {
			char uc1[128], uc2[128];
			int u1 = snprintf(uc1, sizeof(uc1),
					  "del_list sqm-npu.wan.whitelist_ip='%s'", argv[2]);
			int u2 = snprintf(uc2, sizeof(uc2),
					  "add_list sqm-npu.wan.whitelist_ip='%s'", argv[2]);
			if (u1 > 0 && (size_t)u1 < sizeof(uc1) &&
			    u2 > 0 && (size_t)u2 < sizeof(uc2)) {
				const char *cmds[] = { uc1, uc2, "commit sqm-npu" };
				(void)zc_uci_run_batch(cmds, 3);
			}
		}
		return 0;
	}
	if (!strcmp(sub, "whitelist-del") && argc >= 3) {
		char cmd[128];
		if (!zc_valid_ip_or_cidr(argv[2], true)) {
			fprintf(stderr, "sqm-npu-ctl: invalid whitelist entry '%s'\n", argv[2]);
			return 1;
		}
		int n = snprintf(cmd, sizeof(cmd), "whitelist del %s\n", argv[2]);
		if (n < 0 || (size_t)n >= sizeof(cmd))
			return 1;
		if (zc_npu_sqm_cmd(cmd, (size_t)n) != 0)
			return 1;
		if (!zc_root_prefix()[0] && access("/sbin/uci", X_OK) == 0) {
			char uc1[128];
			int u1 = snprintf(uc1, sizeof(uc1),
					  "del_list sqm-npu.wan.whitelist_ip='%s'", argv[2]);
			if (u1 > 0 && (size_t)u1 < sizeof(uc1)) {
				const char *cmds[] = { uc1, "commit sqm-npu" };
				(void)zc_uci_run_batch(cmds, 2);
			}
		}
		return 0;
	}
	if (!strcmp(sub, "reset-stats"))
		return zc_npu_sqm_cmd("reset-stats\n", 12U) == 0 ? 0 : 1;

	fprintf(stderr,
		"Usage: sqm-npu-ctl <status|mac-snap [start end]|mac-clear [mac|all]|"
		"hist-flush [--force]|hist-clear <all|before date|start [end]>|"
		"sync-mac-policy|connections|apply|start|stop|oaf-reload|set-weights|"
		"flow-limit|app-limit|host-limit|unlearn|whitelist-add|whitelist-del|reset-stats>\n");
	return 2;
}
