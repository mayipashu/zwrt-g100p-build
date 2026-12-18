// SPDX-License-Identifier: GPL-2.0-only
/*
 * Minimal freestanding ARM32 hard-float libctsgw.so shim for ZTE ZX279201
 * companion mini-OLT control plane (xpondrvARM32.bin).
 *
 * Implements only ctSgwAppPostMsg():
 *   - Event 7 (getMinioltPonType): returns '0' (0x30, GPON) and initializes
 *     /var/run/zte-miniolt/state.json.
 *   - Event 8 (getMinioltRegionCode): returns 0.
 *   - Event 1 (oltMacReportGemport2Onu): parses {count, gemports[100],
 *     sns[100][8]}, pushes deduplicated active Traffic GEM Port IDs (1..4095)
 *     to /sys/class/net/fttr0/fttr_gem_list, and atomically updates sanitized
 *     JSON (/var/run/zte-miniolt/state.json) without ever logging or storing
 *     raw ONU serial numbers.
 *   - Event 3 (oltMacGetBasicStatsFromDB): populates 12-byte basic stats
 *     (out[0]=0 DetectRogueOnu, out[1]=1 Dnoptenable, out[2..11]=0) using
 *     bytewise uint16_t access on out_len (exact OEM stack layout [r11-22]
 *     adjacent to out_buf[0..11] at [r11-20]).
 *   - Events 2, 6, 9, 18 (and other notification events): return 0.
 *
 * Built with -nostdlib -fno-builtin and raw ARM32 Linux EABI syscalls so the
 * resulting ELF32 hard-float DSO has zero DT_NEEDED and zero GLIBC_* symbols.
 */

#ifdef TEST_HOST
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
#else
typedef __SIZE_TYPE__ size_t;
typedef __UINT8_TYPE__ uint8_t;
typedef __UINT16_TYPE__ uint16_t;
typedef __UINT32_TYPE__ uint32_t;
#endif

#define CTSGW_EVENT_GEMPORT_REPORT	1
#define CTSGW_EVENT_ONU_STATE		2
#define CTSGW_EVENT_BASIC_STATS		3
#define CTSGW_EVENT_OMCI_MSG		6
#define CTSGW_EVENT_GET_PON_TYPE	7
#define CTSGW_EVENT_GET_REGION_CODE	8
#define CTSGW_EVENT_OMCI_WORKING	9
#define CTSGW_EVENT_OMCI_UPDATE		18

#define MINIOLT_PON_TYPE_GPON		0x30U	/* ASCII '0' */
#define MINIOLT_BASIC_STATS_LEN		12U
#define MINIOLT_MAX_GEMS		100U
#define MINIOLT_GEM_MIN			1U
#define MINIOLT_GEM_MAX			4095U
#define MINIOLT_SN_OFFSET		404U	/* 4 + 100 * 4 */
#define MINIOLT_SN_LEN			8U

#define DEFAULT_GEM_LIST_PATH		"/sys/class/net/fttr0/fttr_gem_list"
#define DEFAULT_STATE_DIR		"/var/run/zte-miniolt"
#define DEFAULT_STATE_TMP_PATH		"/var/run/zte-miniolt/state.json.tmp"
#define DEFAULT_STATE_PATH		"/var/run/zte-miniolt/state.json"

#ifdef TEST_HOST
static const char *g_gem_list_path = DEFAULT_GEM_LIST_PATH;
static const char *g_state_dir = DEFAULT_STATE_DIR;
static const char *g_state_tmp_path = DEFAULT_STATE_TMP_PATH;
static const char *g_state_path = DEFAULT_STATE_PATH;

void ctsgw_test_set_paths(const char *gem_list_path, const char *state_dir,
			  const char *state_tmp_path, const char *state_path)
{
	g_gem_list_path = gem_list_path ? gem_list_path : DEFAULT_GEM_LIST_PATH;
	g_state_dir = state_dir ? state_dir : DEFAULT_STATE_DIR;
	g_state_tmp_path = state_tmp_path ? state_tmp_path : DEFAULT_STATE_TMP_PATH;
	g_state_path = state_path ? state_path : DEFAULT_STATE_PATH;
}

static long sys_write_all(int fd, const char *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		ssize_t n = write(fd, buf + off, len - off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		off += (size_t)n;
	}
	return 0;
}

static void write_sysfs_file(const char *path, const char *buf, size_t len)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);

	if (fd < 0)
		return;
	(void)sys_write_all(fd, buf, len);
	close(fd);
}

static void write_atomic_state(const char *dir, const char *tmp_path,
			       const char *final_path, const char *buf,
			       size_t len)
{
	int fd;

	(void)mkdir(dir, 0700);
	fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
		  0600);
	if (fd < 0)
		return;
	if (sys_write_all(fd, buf, len) != 0) {
		close(fd);
		(void)unlink(tmp_path);
		return;
	}
	close(fd);
	if (rename(tmp_path, final_path) != 0)
		(void)unlink(tmp_path);
}
#else

/* Verified from Linux 7.3.6 arch/arm/tools/syscall.tbl and asm/fcntl.h */
#define SYS_write			4L
#define SYS_close			6L
#define SYS_openat			322L
#define SYS_mkdirat			323L
#define SYS_unlinkat			328L
#define SYS_renameat			329L

#define LINUX_AT_FDCWD			(-100L)
#define LINUX_EINTR			4L
#define LINUX_O_WRONLY			00000001L
#define LINUX_O_CREAT			00000100L
#define LINUX_O_TRUNC			00001000L
#define LINUX_O_NOFOLLOW		00100000L	/* ARM32/ARM64 ABI */
#define LINUX_O_CLOEXEC			02000000L

static inline long arm_syscall1(long nr, long a0)
{
	register long r0 __asm__("r0") = a0;
	register long r7 __asm__("r7") = nr;

	__asm__ volatile("svc #0"
			 : "+r"(r0)
			 : "r"(r7)
			 : "memory", "cc");
	return r0;
}

static inline long arm_syscall3(long nr, long a0, long a1, long a2)
{
	register long r0 __asm__("r0") = a0;
	register long r1 __asm__("r1") = a1;
	register long r2 __asm__("r2") = a2;
	register long r7 __asm__("r7") = nr;

	__asm__ volatile("svc #0"
			 : "+r"(r0)
			 : "r"(r1), "r"(r2), "r"(r7)
			 : "memory", "cc");
	return r0;
}

static inline long arm_syscall4(long nr, long a0, long a1, long a2, long a3)
{
	register long r0 __asm__("r0") = a0;
	register long r1 __asm__("r1") = a1;
	register long r2 __asm__("r2") = a2;
	register long r3 __asm__("r3") = a3;
	register long r7 __asm__("r7") = nr;

	__asm__ volatile("svc #0"
			 : "+r"(r0)
			 : "r"(r1), "r"(r2), "r"(r3), "r"(r7)
			 : "memory", "cc");
	return r0;
}

static long sys_write_all(long fd, const char *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		long n = arm_syscall3(SYS_write, fd, (long)(buf + off),
				      (long)(len - off));
		if (n == -LINUX_EINTR)
			continue;
		if (n <= 0)
			return -1;
		off += (size_t)n;
	}
	return 0;
}

static void write_sysfs_file(const char *path, const char *buf, size_t len)
{
	long fd = arm_syscall4(SYS_openat, LINUX_AT_FDCWD, (long)path,
			       LINUX_O_WRONLY | LINUX_O_CLOEXEC, 0);

	if (fd < 0)
		return;
	(void)sys_write_all(fd, buf, len);
	(void)arm_syscall1(SYS_close, fd);
}

static void write_atomic_state(const char *dir, const char *tmp_path,
			       const char *final_path, const char *buf,
			       size_t len)
{
	long fd;

	(void)arm_syscall3(SYS_mkdirat, LINUX_AT_FDCWD, (long)dir, 0700L);
	fd = arm_syscall4(SYS_openat, LINUX_AT_FDCWD, (long)tmp_path,
			  LINUX_O_WRONLY | LINUX_O_CREAT | LINUX_O_TRUNC |
			  LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0600L);
	if (fd < 0)
		return;
	if (sys_write_all(fd, buf, len) != 0) {
		(void)arm_syscall1(SYS_close, fd);
		(void)arm_syscall3(SYS_unlinkat, LINUX_AT_FDCWD,
				   (long)tmp_path, 0L);
		return;
	}
	(void)arm_syscall1(SYS_close, fd);
	if (arm_syscall4(SYS_renameat, LINUX_AT_FDCWD, (long)tmp_path,
			 LINUX_AT_FDCWD, (long)final_path) < 0) {
		(void)arm_syscall3(SYS_unlinkat, LINUX_AT_FDCWD,
				   (long)tmp_path, 0L);
	}
}
#endif

static uint16_t read_u16_le(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0]) | ((uint16_t)p[1] << 8));
}

static void write_u16_le(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static uint32_t read_u32_le(const uint8_t *p)
{
	return ((uint32_t)p[0]) |
	       ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

static void write_u32_le(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
	p[2] = (uint8_t)((v >> 16) & 0xffU);
	p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static size_t buf_append_str(char *dst, size_t cap, size_t pos, const char *s)
{
	while (*s && pos < cap)
		dst[pos++] = *s++;
	return pos;
}

static size_t buf_append_ch(char *dst, size_t cap, size_t pos, char c)
{
	if (pos < cap)
		dst[pos++] = c;
	return pos;
}

/*
 * Division-free unsigned decimal formatter (avoids __aeabi_uidiv under -nostdlib).
 */
static size_t buf_append_u32(char *dst, size_t cap, size_t pos, uint32_t v)
{
	static const uint32_t powers[] = {
		1000000000U, 100000000U, 10000000U, 1000000U, 100000U,
		10000U, 1000U, 100U, 10U, 1U
	};
	int started = 0;
	size_t i;

	for (i = 0; i < sizeof(powers) / sizeof(powers[0]); i++) {
		uint32_t p = powers[i];
		uint32_t digit = 0;

		while (v >= p) {
			v -= p;
			digit++;
		}
		if (digit || started || p == 1U) {
			pos = buf_append_ch(dst, cap, pos, (char)('0' + digit));
			started = 1;
		}
	}
	return pos;
}

static int sn_is_nonzero(const uint8_t *sn)
{
	size_t i;

	for (i = 0; i < MINIOLT_SN_LEN; i++) {
		if (sn[i] != 0)
			return 1;
	}
	return 0;
}

static int sn_equal(const uint8_t *a, const uint8_t *b)
{
	size_t i;

	for (i = 0; i < MINIOLT_SN_LEN; i++) {
		if (a[i] != b[i])
			return 0;
	}
	return 1;
}

static void publish_state_json(uint32_t onu_online, uint32_t onu_total,
			       uint32_t gem_count)
{
	char json[160];
	size_t pos = 0;
#ifdef TEST_HOST
	const char *dir = g_state_dir;
	const char *tmp_path = g_state_tmp_path;
	const char *final_path = g_state_path;
#else
	const char *dir = DEFAULT_STATE_DIR;
	const char *tmp_path = DEFAULT_STATE_TMP_PATH;
	const char *final_path = DEFAULT_STATE_PATH;
#endif

	pos = buf_append_str(json, sizeof(json), pos, "{\"active\":true,\"onu_online\":");
	pos = buf_append_u32(json, sizeof(json), pos, onu_online);
	pos = buf_append_str(json, sizeof(json), pos, ",\"onu_total\":");
	pos = buf_append_u32(json, sizeof(json), pos, onu_total);
	pos = buf_append_str(json, sizeof(json), pos, ",\"gem_count\":");
	pos = buf_append_u32(json, sizeof(json), pos, gem_count);
	pos = buf_append_str(json, sizeof(json), pos, "}\n");

	write_atomic_state(dir, tmp_path, final_path, json, pos);
}

static void handle_gemport_report(const uint8_t *in, int in_len)
{
	uint16_t uniq_gems[MINIOLT_MAX_GEMS];
	uint32_t uniq_gem_count = 0;
	uint32_t count;
	uint32_t max_entries;
	uint32_t onu_online = 0;
	int has_sns = 0;
	char gem_buf[640];
	size_t pos = 0;
	uint32_t i, j;
#ifdef TEST_HOST
	const char *gem_path = g_gem_list_path;
#else
	const char *gem_path = DEFAULT_GEM_LIST_PATH;
#endif

	if (!in || in_len < 4)
		return;

	count = read_u32_le(in);
	if (count > MINIOLT_MAX_GEMS)
		count = MINIOLT_MAX_GEMS;

	max_entries = (uint32_t)(in_len - 4) >> 2;
	if (count > max_entries)
		count = max_entries;

	if (count > 0 && (uint32_t)in_len >= MINIOLT_SN_OFFSET + count * MINIOLT_SN_LEN)
		has_sns = 1;

	for (i = 0; i < count; i++) {
		uint32_t gem = read_u32_le(in + 4U + i * 4U);
		int dup = 0;

		if (gem < MINIOLT_GEM_MIN || gem > MINIOLT_GEM_MAX)
			continue;

		for (j = 0; j < uniq_gem_count; j++) {
			if (uniq_gems[j] == (uint16_t)gem) {
				dup = 1;
				break;
			}
		}
		if (!dup && uniq_gem_count < MINIOLT_MAX_GEMS)
			uniq_gems[uniq_gem_count++] = (uint16_t)gem;
	}

	if (has_sns) {
		for (i = 0; i < count; i++) {
			const uint8_t *sn_i = in + MINIOLT_SN_OFFSET + i * MINIOLT_SN_LEN;
			int dup = 0;

			if (!sn_is_nonzero(sn_i))
				continue;
			for (j = 0; j < i; j++) {
				const uint8_t *sn_j = in + MINIOLT_SN_OFFSET +
						      j * MINIOLT_SN_LEN;
				if (sn_equal(sn_i, sn_j)) {
					dup = 1;
					break;
				}
			}
			if (!dup)
				onu_online++;
		}
		if (onu_online == 0 && uniq_gem_count > 0)
			onu_online = uniq_gem_count;
	} else {
		onu_online = uniq_gem_count;
	}

	for (i = 0; i < uniq_gem_count; i++) {
		if (i > 0)
			pos = buf_append_ch(gem_buf, sizeof(gem_buf), pos, ' ');
		pos = buf_append_u32(gem_buf, sizeof(gem_buf), pos, uniq_gems[i]);
	}
	pos = buf_append_ch(gem_buf, sizeof(gem_buf), pos, '\n');

	write_sysfs_file(gem_path, gem_buf, pos);
	publish_state_json(onu_online, onu_online, uniq_gem_count);
}

__attribute__((visibility("default")))
int ctSgwAppPostMsg(int event, void *in, int in_len, void *out, int *out_len)
{
	switch (event) {
	case CTSGW_EVENT_GET_PON_TYPE:
		if (out && out_len && *out_len >= 4) {
			write_u32_le((uint8_t *)out, MINIOLT_PON_TYPE_GPON);
			*out_len = 4;
		}
		publish_state_json(0U, 0U, 0U);
		return 0;

	case CTSGW_EVENT_GET_REGION_CODE:
		if (out && out_len && *out_len >= 4) {
			write_u32_le((uint8_t *)out, 0U);
			*out_len = 4;
		}
		return 0;

	case CTSGW_EVENT_GEMPORT_REPORT:
		handle_gemport_report((const uint8_t *)in, in_len);
		return 0;

	case CTSGW_EVENT_BASIC_STATS:
		/*
		 * xpondrvARM32.bin:oltMacGetBasicStatsFromDB (0x19e180) passes a
		 * 12-byte output buffer and a 2-byte uint16_t *out_len directly
		 * below out_buf[0] on the stack ([r11-22] vs [r11-20]). Read and
		 * write out_len bytewise as uint16_t so out_buf[0..1] is never
		 * corrupted. Byte 0 = DetectRogueOnu (0), byte 1 = Dnoptenable (1).
		 */
		if (out && out_len) {
			uint8_t *p = (uint8_t *)out;
			uint8_t *lp = (uint8_t *)(void *)out_len;
			uint16_t cap = read_u16_le(lp);
			uint16_t n = cap < MINIOLT_BASIC_STATS_LEN ?
				     cap : (uint16_t)MINIOLT_BASIC_STATS_LEN;
			uint16_t i;

			for (i = 0; i < n; i++)
				p[i] = 0;
			if (n >= 2U)
				p[1] = 1U;
			write_u16_le(lp, n);
		}
		return 0;

	case CTSGW_EVENT_ONU_STATE:
	case CTSGW_EVENT_OMCI_MSG:
	case CTSGW_EVENT_OMCI_WORKING:
	case CTSGW_EVENT_OMCI_UPDATE:
	default:
		return 0;
	}
}
