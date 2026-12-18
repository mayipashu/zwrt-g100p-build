/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef ZTE_EPON_FEC_H
#define ZTE_EPON_FEC_H

#include <sys/ioctl.h>
#include "zte_pond.h"
#include "zte_pon_shm.h"

/* These are driver enable bits, not a claim that FEC corrected a frame. */
static inline uint8_t zte_read_epon_fec(int fd, const struct zte_pon_info *info)
{
	struct zte_pon_epon_info ep = { 0 };

	if (!info->initialized || !zte_mode_is_epon(info->pon_mode) ||
	    ioctl(fd, ZTE_PON_IOC_GET_EPON_INFO, &ep) != 0 ||
	    ep.version != ZTE_PON_EPON_INFO_VERSION || ep.pon_mode != info->pon_mode ||
	    ep.fec_rx_en > 1 || ep.fec_tx_en > 1)
		return 0;
	return ZTE_EPON_FEC_VALID | (ep.fec_rx_en ? ZTE_EPON_FEC_RX : 0) |
	       (ep.fec_tx_en ? ZTE_EPON_FEC_TX : 0);
}

#endif
