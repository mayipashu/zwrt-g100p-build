/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef ZWRT_ZRAM_STATS_H
#define ZWRT_ZRAM_STATS_H
#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

struct zram_stats {
	uint64_t original, compressed, physical, peak;
};

/* mm_stat fields 1..5: orig_data_size compr_data_size mem_used_total
 * mem_limit mem_used_max. Further fields depend on the kernel version. */
static inline bool zram_parse(const char *s, struct zram_stats *stats)
{
	uint64_t v[5];
	char *end;

	for (unsigned i = 0; i < 5; ++i) {
		while (isspace((unsigned char)*s))
			++s;
		if (!isdigit((unsigned char)*s))
			return false;
		errno = 0;
		v[i] = strtoull(s, &end, 10);
		if (errno || (*end && !isspace((unsigned char)*end)))
			return false;
		s = end;
	}
	*stats = (struct zram_stats){ v[0], v[1], v[2], v[4] };
	return true;
}
#endif
