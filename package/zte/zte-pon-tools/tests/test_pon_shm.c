/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Host-runnable C11 characterization test for zte_pon_shm.h SeqLock ABI v4.
 * Compile & run on Linux or macOS:
 *   cc -std=c11 -O2 -Wall -Wextra -I../src test_pon_shm.c -o test_pon_shm && ./test_pon_shm
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "zte_pon_shm.h"

int main(void)
{
	struct zte_pon_shm shm;
	struct zte_pon_shm out;

	memset(&shm, 0, sizeof(shm));
	shm.magic = ZTE_PON_SHM_MAGIC;
	shm.version = ZTE_PON_SHM_VERSION;
	shm.static_gen = 3U;

	/* 1. Writer active (odd sequence) must reject snapshot read */
	zte_pon_shm_write_begin(&shm);
	assert((shm.seq & 1U) == 1U);
	shm.opt_rx_dbm_x100 = -1842;
	shm.opt_tx_dbm_x100 = 246;
	snprintf(shm.mode_str, sizeof(shm.mode_str), "xgpon");
	assert(!zte_pon_shm_read_snapshot(&shm, &out));

	/* 2. Writer commit (even sequence) must yield bit-exact snapshot */
	zte_pon_shm_write_end(&shm);
	assert((shm.seq & 1U) == 0U);
	assert(shm.seq == 2U);
	assert(zte_pon_shm_read_snapshot(&shm, &out));
	assert(out.seq == 2U);
	assert(out.static_gen == 3U);
	assert(out.opt_rx_dbm_x100 == -1842);
	assert(out.opt_tx_dbm_x100 == 246);
	assert(strcmp(out.mode_str, "xgpon") == 0);

	/* 3. Ring-buffer wraparound invariant across 75 samples (capacity 60) */
	for (int i = 0; i < 75; i++) {
		shm.rx_dbm_ring[shm.opt_ring_head] = (int16_t)(-2000 + i);
		shm.opt_ring_head = (uint16_t)((shm.opt_ring_head + 1U) % ZTE_PON_SHM_HIST_LEN);
		if (shm.opt_ring_count < ZTE_PON_SHM_HIST_LEN)
			shm.opt_ring_count++;
	}
	assert(shm.opt_ring_count == ZTE_PON_SHM_HIST_LEN);
	assert(shm.opt_ring_head == 15U);
	/* Oldest retained sample is i=15 (-1985), newest is i=74 (-1926) */
	assert(shm.rx_dbm_ring[shm.opt_ring_head] == -1985);
	assert(shm.rx_dbm_ring[(shm.opt_ring_head + ZTE_PON_SHM_HIST_LEN - 1U) % ZTE_PON_SHM_HIST_LEN] == -1926);

	printf("PASS: zte_pon_shm v%u SeqLock & 60-point ring invariants verified (sizeof=%zu bytes)\n",
	       (unsigned int)ZTE_PON_SHM_VERSION, sizeof(struct zte_pon_shm));
	return 0;
}
