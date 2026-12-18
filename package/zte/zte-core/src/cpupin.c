// SPDX-License-Identifier: GPL-2.0-only
/*
 * cpupin: Multi-thread CPU affinity + nice priority pinning applet for zte-core.
 *
 * Isolates control-plane daemons (uhttpd, rpcd, quickstart, dnsmasq, usteerd,
 * sqm-npu-autorate, zte-pond) onto CPU0 at nice +5 so CPU1 stays dedicated to
 * MT7993 PCIe Wi-Fi 7 IRQ / TASKLET / NET_RX processing.
 *
 * Matches both /proc/<pid>/comm (which Linux truncates to 15 chars, e.g.
 * "sqm-npu-autorat") and /proc/<pid>/cmdline argv[0] basename, then applies
 * sched_setaffinity() + setpriority() to every thread in /proc/<pid>/task/<tid>.
 */
#include "zte_core.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#ifdef __linux__
#include <sched.h>
#endif

#define CPUPIN_MAX_NAMES	64U
#define CPUPIN_NAME_LEN		64U
#define CPUPIN_PATH_MAX		512U

struct cpupin_cfg {
	bool cpu_all;
	int target_cpu;
	bool set_nice;
	int nice_val;
	bool dry_run;
	bool verbose;
	const char *proc_root;
	size_t n_names;
	char names[CPUPIN_MAX_NAMES][CPUPIN_NAME_LEN];
};

static bool parse_strict_int(const char *s, long min_v, long max_v, int *out)
{
	char *end = NULL;
	long v;

	if (!s || !*s || isspace((unsigned char)*s))
		return false;
	errno = 0;
	v = strtol(s, &end, 10);
	if (errno != 0 || !end || *end != '\0' || v < min_v || v > max_v)
		return false;
	*out = (int)v;
	return true;
}

static bool is_numeric_name(const char *s)
{
	if (!s || !*s)
		return false;
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		if (!isdigit(*p))
			return false;
	}
	return true;
}

static bool add_comm_list(struct cpupin_cfg *cfg, const char *list)
{
	const char *p = list;

	if (!list || !*list)
		return false;
	while (*p) {
		const char *comma = strchr(p, ',');
		size_t len = comma ? (size_t)(comma - p) : strlen(p);

		if (len == 0 || len >= CPUPIN_NAME_LEN || cfg->n_names >= CPUPIN_MAX_NAMES)
			return false;
		memcpy(cfg->names[cfg->n_names], p, len);
		cfg->names[cfg->n_names][len] = '\0';
		cfg->n_names++;
		if (!comma)
			break;
		p = comma + 1;
		if (!*p)
			return false;
	}
	return cfg->n_names > 0;
}

static bool name_in_list(const struct cpupin_cfg *cfg, const char *name)
{
	if (!name || !*name)
		return false;
	for (size_t i = 0; i < cfg->n_names; i++) {
		if (strcmp(cfg->names[i], name) == 0)
			return true;
	}
	return false;
}

static bool read_proc_comm(const char *proc_root, const char *pid_str,
			   char *out, size_t out_sz)
{
	char path[CPUPIN_PATH_MAX];
	int n = snprintf(path, sizeof(path), "%s/%s/comm", proc_root, pid_str);
	FILE *fp;
	size_t len;

	if (n < 0 || (size_t)n >= sizeof(path))
		return false;
	fp = fopen(path, "r");
	if (!fp)
		return false;
	if (!fgets(out, (int)out_sz, fp)) {
		fclose(fp);
		return false;
	}
	fclose(fp);
	len = strlen(out);
	while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r'))
		out[--len] = '\0';
	return len > 0;
}

static bool read_proc_argv0_base(const char *proc_root, const char *pid_str,
				 char *out, size_t out_sz)
{
	char path[CPUPIN_PATH_MAX];
	char buf[512];
	int n = snprintf(path, sizeof(path), "%s/%s/cmdline", proc_root, pid_str);
	FILE *fp;
	size_t rd;
	const char *base;

	if (n < 0 || (size_t)n >= sizeof(path))
		return false;
	fp = fopen(path, "r");
	if (!fp)
		return false;
	rd = fread(buf, 1, sizeof(buf) - 1, fp);
	fclose(fp);
	if (rd == 0)
		return false;
	buf[rd] = '\0';
	if (buf[0] == '\0')
		return false;
	base = strrchr(buf, '/');
	base = base ? (base + 1) : buf;
	{
		size_t blen = strlen(base);

		if (blen == 0 || blen >= out_sz)
			return false;
		memcpy(out, base, blen + 1);
	}
	return true;
}

static bool apply_tid(const struct cpupin_cfg *cfg, int ncpu, pid_t pid,
		      pid_t tid, const char *matched_name)
{
	if (cfg->dry_run) {
		if (cfg->cpu_all) {
			printf("match pid=%d tid=%d name=%s cpu=all",
			       (int)pid, (int)tid, matched_name);
		} else {
			printf("match pid=%d tid=%d name=%s cpu=%d",
			       (int)pid, (int)tid, matched_name, cfg->target_cpu);
		}
		if (cfg->set_nice)
			printf(" nice=%d", cfg->nice_val);
		printf("\n");
		return true;
	}

#ifdef __linux__
	{
		cpu_set_t mask;
		int max_cpu = ncpu;

		CPU_ZERO(&mask);
		if (max_cpu > CPU_SETSIZE)
			max_cpu = CPU_SETSIZE;
		if (cfg->cpu_all) {
			for (int c = 0; c < max_cpu; c++)
				CPU_SET(c, &mask);
		} else {
			if (cfg->target_cpu < 0 || cfg->target_cpu >= max_cpu)
				return false;
			CPU_SET(cfg->target_cpu, &mask);
		}
		if (sched_setaffinity(tid, sizeof(mask), &mask) != 0) {
			if (errno == ESRCH)
				return false;
		}
	}
#else
	(void)ncpu;
#endif

	if (cfg->set_nice) {
		if (setpriority(PRIO_PROCESS, (id_t)tid, cfg->nice_val) != 0) {
			if (errno == ESRCH)
				return false;
		}
	}
	return true;
}

static unsigned int pin_process_threads(const struct cpupin_cfg *cfg, int ncpu,
					const char *pid_str, pid_t pid,
					const char *matched_name)
{
	char task_dir[CPUPIN_PATH_MAX];
	int n = snprintf(task_dir, sizeof(task_dir), "%s/%s/task",
			 cfg->proc_root, pid_str);
	DIR *td;
	unsigned int pinned = 0;

	if (n < 0 || (size_t)n >= sizeof(task_dir))
		return 0;
	td = opendir(task_dir);
	if (!td) {
		if (apply_tid(cfg, ncpu, pid, pid, matched_name))
			pinned++;
		return pinned;
	}

	struct dirent *te;
	while ((te = readdir(td)) != NULL) {
		int tid_i = 0;

		if (!is_numeric_name(te->d_name))
			continue;
		if (!parse_strict_int(te->d_name, 1, INT_MAX, &tid_i))
			continue;
		if (apply_tid(cfg, ncpu, pid, (pid_t)tid_i, matched_name))
			pinned++;
	}
	closedir(td);
	return pinned;
}

static void cpupin_usage(void)
{
	fprintf(stderr,
		"Usage: zte-core cpupin --comm <name1,name2,...> "
		"[--cpu <N|all>] [--nice <-20..19>] "
		"[--proc-root <dir>] [--dry-run] [--verbose]\n");
}

int zte_cpupin_main(int argc, char **argv)
{
	struct cpupin_cfg cfg;
	long ncpu_l;
	int ncpu;
	bool custom_proc = false;
	DIR *pd;
	struct dirent *pe;
	pid_t self_pid = getpid();
	unsigned int matched_procs = 0;
	unsigned int pinned_tids = 0;

	memset(&cfg, 0, sizeof(cfg));
	cfg.proc_root = "/proc";

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			cpupin_usage();
			return 0;
		} else if (strcmp(argv[i], "--comm") == 0 && i + 1 < argc) {
			if (!add_comm_list(&cfg, argv[++i])) {
				fprintf(stderr, "cpupin: invalid --comm list\n");
				return 2;
			}
		} else if (strcmp(argv[i], "--cpu") == 0 && i + 1 < argc) {
			const char *val = argv[++i];

			if (strcmp(val, "all") == 0) {
				cfg.cpu_all = true;
			} else if (parse_strict_int(val, 0, 1023, &cfg.target_cpu)) {
				cfg.cpu_all = false;
			} else {
				fprintf(stderr, "cpupin: invalid --cpu value: %s\n", val);
				return 2;
			}
		} else if (strcmp(argv[i], "--nice") == 0 && i + 1 < argc) {
			if (!parse_strict_int(argv[++i], -20, 19, &cfg.nice_val)) {
				fprintf(stderr, "cpupin: invalid --nice value\n");
				return 2;
			}
			cfg.set_nice = true;
		} else if (strcmp(argv[i], "--proc-root") == 0 && i + 1 < argc) {
			cfg.proc_root = argv[++i];
			custom_proc = true;
		} else if (strcmp(argv[i], "--dry-run") == 0) {
			cfg.dry_run = true;
		} else if (strcmp(argv[i], "--verbose") == 0) {
			cfg.verbose = true;
		} else {
			fprintf(stderr, "cpupin: unknown option: %s\n", argv[i]);
			cpupin_usage();
			return 2;
		}
	}

	if (cfg.n_names == 0) {
		fprintf(stderr, "cpupin: --comm is required\n");
		cpupin_usage();
		return 2;
	}

	ncpu_l = sysconf(_SC_NPROCESSORS_ONLN);
	ncpu = (ncpu_l > 0 && ncpu_l <= 1024) ? (int)ncpu_l : 1;

	if (!cfg.dry_run && !custom_proc) {
		if (ncpu < 2)
			return 0;
		if (!cfg.cpu_all && cfg.target_cpu >= ncpu)
			return 0;
	}

	pd = opendir(cfg.proc_root);
	if (!pd) {
		fprintf(stderr, "cpupin: cannot open %s: %s\n",
			cfg.proc_root, strerror(errno));
		return 1;
	}

	while ((pe = readdir(pd)) != NULL) {
		char comm[128];
		char argv0[128];
		int pid_i = 0;
		const char *matched = NULL;

		if (!is_numeric_name(pe->d_name))
			continue;
		if (!parse_strict_int(pe->d_name, 1, INT_MAX, &pid_i))
			continue;
		if (!custom_proc && (pid_t)pid_i == self_pid)
			continue;

		if (read_proc_comm(cfg.proc_root, pe->d_name, comm, sizeof(comm)) &&
		    name_in_list(&cfg, comm)) {
			matched = comm;
		} else if (read_proc_argv0_base(cfg.proc_root, pe->d_name,
						argv0, sizeof(argv0)) &&
			   name_in_list(&cfg, argv0)) {
			matched = argv0;
		}

		if (!matched)
			continue;

		matched_procs++;
		pinned_tids += pin_process_threads(&cfg, ncpu, pe->d_name,
						   (pid_t)pid_i, matched);
	}
	closedir(pd);

	if (cfg.verbose) {
		printf("cpupin: procs=%u tids=%u cpu=%s",
		       matched_procs, pinned_tids,
		       cfg.cpu_all ? "all" : "");
		if (!cfg.cpu_all)
			printf("%d", cfg.target_cpu);
		if (cfg.set_nice)
			printf(" nice=%d", cfg.nice_val);
		printf("\n");
	}
	return 0;
}
