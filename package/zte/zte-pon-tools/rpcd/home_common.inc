/* SPDX-License-Identifier: GPL-2.0-only */
#define RPC_HOME_MAX_CLIENTS	64U
#define RPC_HOME_MAX_SEEN_MACS	128U
#define RPC_HOME_MAX_LEASES	128U
#define RPC_HOME_MAX_WIFI_MACS	128U
#define RPC_HOME_MAX_BR_PORTS	32U

/* Linux kernel ABI struct __fdb_entry (16 bytes) for /sys/class/net/br-lan/brforward */
struct rpc_br_fdb_entry {
	uint8_t  mac_addr[6];
	uint8_t  port_no;
	uint8_t  is_local;
	uint32_t ageing_timer_value;
	uint8_t  port_hi;
	uint8_t  pad0;
	uint16_t unused;
};

_Static_assert(sizeof(struct rpc_br_fdb_entry) == 16U,
	       "rpc_br_fdb_entry must match Linux 16-byte __fdb_entry");

struct rpc_cpu_ticks {
	uint64_t user;
	uint64_t nice;
	uint64_t system;
	uint64_t idle;
	uint64_t iowait;
	uint64_t irq;
	uint64_t softirq;
	uint64_t steal;
	bool     valid;
};

struct rpc_cpu_pct {
	uint32_t cpu0_pct;
	uint32_t cpu1_pct;
	uint32_t total_pct;
	uint32_t sirq_pct;
	uint32_t irq_pct;
	uint32_t usr_pct;
	uint32_t sys_pct;
};

struct rpc_mem_info {
	uint32_t total_kb;
	uint32_t avail_kb;
	uint32_t used_kb;
	uint32_t free_kb;
	uint32_t buffers_kb;
	uint32_t cached_kb;
	uint32_t slab_kb;
	uint32_t used_pct;
	uint32_t zram_total_kb;
	uint32_t zram_used_kb;
};

struct rpc_wifi_info {
	bool     woe_enabled;
	char     mode[32];
	uint32_t stas;
	bool     ap5_up;
	bool     ap24_up;
};

struct rpc_wan_info {
	char     ifname[32];
	bool     up;
	uint64_t rx_bytes;
	uint64_t tx_bytes;
	uint64_t rx_bps;
	uint64_t tx_bps;
	bool     has_rtt;
	double   rtt_ms;
};

struct rpc_usb_info {
	bool mounted;
	char device[32];
	char mountpoint[128];
};

struct rpc_dhcp_lease {
	uint8_t mac[6];
	char    ip[24];
	char    hostname[64];
};

struct rpc_client_entry {
	char ip[24];
	char mac[18];
	char hostname[64];
	bool wireless;
};

struct rpc_clients_info {
	uint32_t total;
	uint32_t wired;
	uint32_t wireless;
	uint32_t list_count;
	struct rpc_client_entry list[RPC_HOME_MAX_CLIENTS];
};

/* Single-threaded rpcd uloop buffers — keep stack frames tiny on musl */
static char g_home_scratch[16384 + 2];
static struct rpc_dhcp_lease g_home_leases[RPC_HOME_MAX_LEASES];
static struct rpc_clients_info g_home_clients;

static struct rpc_cpu_ticks g_cpu_prev_all;
static struct rpc_cpu_ticks g_cpu_prev_0;
static struct rpc_cpu_ticks g_cpu_prev_1;
static uint64_t g_cpu_prev_ms = 0ULL;
static struct rpc_cpu_pct g_cpu_last_pct;
static bool g_cpu_have_pct = false;

#define RPC_WAN_RATE_HIST_CAP	16U
#define RPC_WAN_RATE_WIN_MS	6000ULL
#define RPC_WAN_RATE_MIN_DT_MS	1000ULL
#define RPC_WAN_RATE_MED_STEP_MS 1500ULL
#define RPC_WAN_RATE_STALE_MS	30000ULL
#define RPC_WAN_RATE_PRUNE_MS	20000ULL

struct rpc_wan_sample {
	uint64_t ts_ms;
	uint64_t rx_bytes;
	uint64_t tx_bytes;
};

struct rpc_wan_rate_state {
	bool     valid;
	char     ifname[32];
	uint32_t count;
	struct rpc_wan_sample hist[RPC_WAN_RATE_HIST_CAP];
	uint64_t w_rx_bps[3];
	uint64_t w_tx_bps[3];
	uint32_t w_count;
	uint64_t w_last_ms;
	uint64_t rx_bps;
	uint64_t tx_bps;
};

static struct rpc_wan_rate_state g_wan_prev;

static void rpc_copy_str(char *dst, size_t dst_sz, const char *src)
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

static bool rpc_contains_ci(const char *haystack, const char *needle)
{
	size_t nlen;

	if (!haystack || !needle)
		return false;
	nlen = strlen(needle);
	if (nlen == 0U)
		return true;
	for (const char *p = haystack; *p != '\0'; p++) {
		size_t i = 0U;

		while (i < nlen && p[i] != '\0' &&
		       tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i]))
			i++;
		if (i == nlen)
			return true;
	}
	return false;
}

static ssize_t rpc_read_file_raw(const char *path, char *buf, size_t buf_sz)
{
	int fd;
	size_t total = 0U;

	if (!buf || buf_sz == 0U)
		return -1;
	buf[0] = '\0';

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;

	while (total + 1U < buf_sz) {
		ssize_t n = read(fd, buf + total, buf_sz - 1U - total);

		if (n > 0) {
			total += (size_t)n;
		} else if (n == 0) {
			break;
		} else {
			if (errno == EINTR)
				continue;
			close(fd);
			buf[0] = '\0';
			return -1;
		}
	}
	close(fd);
	buf[total] = '\0';
	return (ssize_t)total;
}

static bool rpc_read_line(const char *path, char *out, size_t out_sz)
{
	ssize_t n = rpc_read_file_raw(path, out, out_sz);
	size_t len;

	if (n <= 0) {
		if (out && out_sz > 0U)
			out[0] = '\0';
		return false;
	}
	len = (size_t)n;
	for (size_t i = 0U; i < len; i++) {
		if (out[i] == '\n' || out[i] == '\r') {
			out[i] = '\0';
			len = i;
			break;
		}
	}
	while (len > 0U && isspace((unsigned char)out[len - 1U]))
		out[--len] = '\0';
	return out[0] != '\0';
}

static uint64_t rpc_read_u64(const char *path, uint64_t defval)
{
	char buf[64];
	char *endp = NULL;
	unsigned long long v;

	if (!rpc_read_line(path, buf, sizeof(buf)))
		return defval;
	errno = 0;
	v = strtoull(buf, &endp, 10);
	if (errno != 0 || endp == buf)
		return defval;
	return (uint64_t)v;
}

static int32_t rpc_read_i32(const char *path, int32_t defval)
{
	char buf[64];
	char *endp = NULL;
	long v;

	if (!rpc_read_line(path, buf, sizeof(buf)))
		return defval;
	errno = 0;
	v = strtol(buf, &endp, 10);
	if (errno != 0 || endp == buf)
		return defval;
	return (int32_t)v;
}

static uint32_t rpc_pct_u64(uint64_t num, uint64_t den)
{
	uint64_t v;

	if (den == 0ULL)
		return 0U;
	v = (num * 100ULL + den / 2ULL) / den;
	return v > 100ULL ? 100U : (uint32_t)v;
}
