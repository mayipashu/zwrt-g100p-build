/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <sys/ioctl.h>
#include "zte_pond.h"

static unsigned calls;
static int rc;
static struct zte_pon_epon_info sample;

static int read_fixture(int fd, unsigned long request, struct zte_pon_epon_info *out)
{
	assert(fd == 41);
	assert(request == ZTE_PON_IOC_GET_EPON_INFO);
	++calls;
	*out = sample;
	return rc;
}

#define ioctl read_fixture
#include "zte_epon_fec.h"
#undef ioctl

bool zte_mode_is_epon(uint8_t mode)
{
	return mode == ZTE_PON_MODE_EPON || mode == ZTE_PON_MODE_10GEPON_ASYM ||
	       mode == ZTE_PON_MODE_10GEPON_SYM;
}

int main(void)
{
	struct zte_pon_info info = { .initialized = 1, .pon_mode = ZTE_PON_MODE_XGPON };
	struct zte_pon_shm shm = { 0 };

	assert(shm.epon_fec_flags == 0);
	assert(!zte_read_epon_fec(41, &info));
	info.pon_mode = ZTE_PON_MODE_10GEPON_ASYM;
	info.initialized = 0;
	assert(!zte_read_epon_fec(41, &info));
	assert(!calls);
	info.initialized = 1;
	sample.pon_mode = info.pon_mode;
	sample.version = ZTE_PON_EPON_INFO_VERSION;
	for (unsigned bits = 0; bits < 4; ++bits) {
		sample.fec_rx_en = bits & 1;
		sample.fec_tx_en = bits >> 1;
		shm.epon_fec_flags = zte_read_epon_fec(41, &info);
		assert(shm.epon_fec_flags == (ZTE_EPON_FEC_VALID | bits));
	}
	rc = -1;
	assert(!zte_read_epon_fec(41, &info));
	rc = 0;
	sample.pon_mode = ZTE_PON_MODE_EPON;
	assert(!zte_read_epon_fec(41, &info));
	sample.pon_mode = info.pon_mode;
	sample.version++;
	assert(!zte_read_epon_fec(41, &info));
	sample.version--;
	sample.fec_rx_en = 2;
	assert(!zte_read_epon_fec(41, &info));
	return 0;
}
