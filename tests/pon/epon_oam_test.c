/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Offline wire-level regression test for CTC 3.0 10G-EPON Sym OAM engine
 * (Issue #7: Passive IEEE discovery -> 2-stage CTC 0x30 7-byte confirm ->
 *  CTC Auth 0x05 -> 9-byte Triple Churning 0x09 -> 54B ONU-SN / Cap-1/2/3 /
 *  IEEE FEC -> Port VLAN c7/0021 with 0x37 object context + keepalive).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <assert.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "zte_pond.h"

/* Minimal stubs required by epon_oam.c without pulling in daemon main.c */
static uint64_t g_fake_now_ms = 10000ULL;
static bool g_mock_ddm_ok = false;
static uint8_t g_mock_ddm_raw[10] = { 0 };

bool zte_read_bosa_ddm_raw(int bus_override, uint8_t a2_60[10], int *bus_out)
{
	(void)bus_override;
	if (bus_out)
		*bus_out = g_mock_ddm_ok ? 0 : -1;
	if (!g_mock_ddm_ok)
		return false;
	memcpy(a2_60, g_mock_ddm_raw, 10U);
	return true;
}

uint64_t zte_mono_ms(void)
{
	return g_fake_now_ms;
}

void zte_secure_zero(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;

	while (len--)
		*p++ = 0;
}

const char *zte_auth_meaning_str(int status)
{
	switch (status) {
	case 1: return "authenticated";
	case 2: return "loid_not_found";
	case 3: return "password_error";
	default: return "unknown";
	}
}

void zte_pond_log_event(struct zte_pond_ctx *ctx, const char *type,
			const char *fmt, ...)
{
	(void)ctx;
	(void)type;
	(void)fmt;
}

void zte_pond_log_event_prio(struct zte_pond_ctx *ctx, int prio,
			     const char *type, const char *fmt, ...)
{
	(void)ctx;
	(void)prio;
	(void)type;
	(void)fmt;
}

static uint16_t rd_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

static size_t build_olt_oam(uint8_t *out, uint16_t flags, uint8_t code,
			    const uint8_t *body, size_t body_len)
{
	static const uint8_t slow_mac[6] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x02 };
	static const uint8_t olt_mac[6] = { 0x00, 0x25, 0x9e, 0x11, 0x22, 0x33 };
	size_t len = 18U + body_len;

	memset(out, 0, len < 64U ? 64U : len);
	memcpy(out + 0, slow_mac, 6);
	memcpy(out + 6, olt_mac, 6);
	out[12] = 0x88U;
	out[13] = 0x09U;
	out[14] = 0x03U;
	out[15] = (uint8_t)(flags >> 8);
	out[16] = (uint8_t)(flags & 0xffU);
	out[17] = code;
	if (body && body_len)
		memcpy(out + 18, body, body_len);
	return len < 64U ? 64U : len;
}

static size_t read_tx_frame(int peer_fd, uint8_t *buf, size_t cap)
{
	ssize_t n = recv(peer_fd, buf, cap, MSG_DONTWAIT);

	assert(n >= 64);
	assert(buf[12] == 0x88U && buf[13] == 0x09U && buf[14] == 0x03U);
	return (size_t)n;
}

int main(void)
{
	int fds[2];
	struct zte_pond_ctx *ctx;
	uint8_t rx[256], tx[512], body[128];
	size_t rx_len, tx_len, off;

	assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) == 0);
	ctx = calloc(1, sizeof(*ctx));
	assert(ctx != NULL);

	ctx->pon_fd = fds[0];
	ctx->oam_fd = -1;
	ctx->auth_status = -1;
	ctx->last_onu_state = 5U;
	ctx->cfg.pon_mode = ZTE_PON_MODE_10GEPON_SYM;
	snprintf(ctx->cfg.oam_profile, sizeof(ctx->cfg.oam_profile), "ctc");
	snprintf(ctx->cfg.epon_auth_mode, sizeof(ctx->cfg.epon_auth_mode), "auto");
	ctx->cfg.ctc_oui[0] = 0x11U;
	ctx->cfg.ctc_oui[1] = 0x11U;
	ctx->cfg.ctc_oui[2] = 0x11U;
	ctx->cfg.ge_ports = 4U;
	snprintf(ctx->cfg.vendor_id, sizeof(ctx->cfg.vendor_id), "ZTEG");
	snprintf(ctx->cfg.onu_model, sizeof(ctx->cfg.onu_model), "17N6");
	snprintf(ctx->cfg.equipment_id, sizeof(ctx->cfg.equipment_id), "G100P-17N6");
	snprintf(ctx->cfg.hw_ver, sizeof(ctx->cfg.hw_ver), "V3.0");
	snprintf(ctx->cfg.sw_ver_a, sizeof(ctx->cfg.sw_ver_a), "V2.0.0P6T1");
	snprintf(ctx->cfg.loid, sizeof(ctx->cfg.loid), "TESTLOID0001");
	snprintf(ctx->cfg.loid_passwd, sizeof(ctx->cfg.loid_passwd), "PASS1234");
	ctx->local_mac[0] = 0x02U;
	ctx->local_mac[5] = 0x77U;
	zte_oam_reset_state(ctx);

	static const uint8_t olt_local_tlv[16] = {
		0x01, 16, 0x01, 0x00, 0x02, 0x00, 0x15, 0x05, 0xee,
		0x11, 0x11, 0x11, 0x00, 0x01, 0x02, 0x03
	};

	/* 1. OLT ACTIVE_SEND_LOCAL (0x0008) -> ONU replies 0x0028, State=0x06, Config=0x14 */
	memset(body, 0, sizeof(body));
	memcpy(body, olt_local_tlv, 16);
	rx_len = build_olt_oam(rx, 0x0008U, 0x00U, body, 17);
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx_len >= 64U);
	assert(rd_be16(&tx[15]) == 0x0028U);
	assert(tx[17] == 0x00U);
	assert(tx[18] == 0x01U && tx[19] == 16U);
	assert(tx[18 + 5] == 0x06U); /* Parser/Mux Discard while Evaluating */
	assert(tx[18 + 6] == 0x14U); /* Passive + LinkEvents + VarRetrieval */
	assert(tx[18 + 16] == 0x02U && tx[18 + 17] == 16U); /* Echoed Remote TLV */
	assert(tx[18 + 32] == 0x00U); /* No 0xfe TLV during IEEE Evaluating */

	/* 2. OLT CTC Ext Offer (0x0050 + 0xfe Version=0x00) -> ONU 19B Offer (Version=0x00) */
	off = 0;
	memcpy(&body[off], olt_local_tlv, 16); off += 16;
	body[off++] = 0xfeU; body[off++] = 11U;
	body[off++] = 0x11U; body[off++] = 0x11U; body[off++] = 0x11U;
	body[off++] = 0x01U; body[off++] = 0x00U;
	body[off++] = 0x11U; body[off++] = 0x11U; body[off++] = 0x11U; body[off++] = 0x30U;
	body[off++] = 0x00U;
	rx_len = build_olt_oam(rx, 0x0050U, 0x00U, body, off);
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(rd_be16(&tx[15]) == 0x0050U);
	assert(tx[18 + 5] == 0x00U); /* State FWD */
	assert(tx[18 + 32] == 0xfeU && tx[18 + 33] == 19U);
	assert(tx[18 + 32 + 5] == 0x01U && tx[18 + 32 + 6] == 0x00U); /* Offer Version=0 */

	/* 3. OLT CTC 3.0 Confirm (7B 0xfe Version=0x30) -> ONU exact 7B Confirm ACK */
	off = 0;
	memcpy(&body[off], olt_local_tlv, 16); off += 16;
	body[off++] = 0xfeU; body[off++] = 7U;
	body[off++] = 0x11U; body[off++] = 0x11U; body[off++] = 0x11U;
	body[off++] = 0x01U; body[off++] = 0x30U;
	body[off++] = 0x00U;
	rx_len = build_olt_oam(rx, 0x0050U, 0x00U, body, off);
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(ctx->oam_discovery_complete && ctx->oam_ctc_supported);
	assert(ctx->oam_ctc_version == 0x30U);
	assert(tx[18 + 32] == 0xfeU && tx[18 + 33] == 7U);
	assert(tx[18 + 32 + 5] == 0x01U && tx[18 + 32 + 6] == 0x30U);
	assert(tx[18 + 32 + 7] == 0x00U); /* End-of-TLV immediately after 7B confirm */

	/* 4. CTC LOID Auth Request (Opcode 0x05) -> 44B Response + Auth Success (0x03) */
	static const uint8_t auth_req[] = { 0x11, 0x11, 0x11, 0x05, 0x01, 0x00, 0x01, 0x01 };
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, auth_req, sizeof(auth_req));
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[17] == 0xfeU && tx[21] == 0x05U && tx[22] == 0x02U);
	assert(rd_be16(&tx[23]) == 37U && tx[25] == 0x01U);
	assert(memcmp(&tx[26], "TESTLOID0001", 12) == 0);
	assert(memcmp(&tx[50], "PASS1234", 8) == 0);

	/* Unsupported Auth_Type -> 9B CTC NAK (desire=0x01 LOID) */
	static const uint8_t auth_req_unk[] = { 0x11, 0x11, 0x11, 0x05, 0x01, 0x00, 0x01, 0x03 };
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, auth_req_unk, sizeof(auth_req_unk));
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[21] == 0x05U && tx[22] == 0x02U && rd_be16(&tx[23]) == 2U);
	assert(tx[25] == 0x02U && tx[26] == 0x01U);

	/* Auth Success (Length=0) -> auth_status=1, service_ready=true */
	static const uint8_t auth_ok[] = { 0x11, 0x11, 0x11, 0x05, 0x03, 0x00, 0x00 };
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, auth_ok, sizeof(auth_ok));
	zte_oam_process_frame(ctx, rx, rx_len);
	assert(ctx->auth_status == 1 && ctx->service_ready);
	assert(strcmp(ctx->backend_state, "ready") == 0);

	/* 5. CTC Triple Churning (Opcode 0x09) -> 9-byte key for 10G-EPON Sym */
	static const uint8_t churn_req[] = { 0x11, 0x11, 0x11, 0x09, 0x00, 0x00 };
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, churn_req, sizeof(churn_req));
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[17] == 0xfeU && tx[21] == 0x09U && tx[22] == 0x01U && tx[23] == 0x01U);
	assert(memcmp(&tx[24], ctx->oam_churning_key, 9) == 0);
	assert(ctx->oam_churning_valid && ctx->oam_churning_cnt == 1U);

	/* 6. CTC 3.0 Extended Variable Get: ONU-SN (54B), Cap-1 (26B), Cap-2 (16B), Cap-3 (3B), FEC (4B) */
	static const uint8_t get_req[] = {
		0x11, 0x11, 0x11, 0x01,
		0xc7, 0x00, 0x01,
		0xc7, 0x00, 0x04,
		0xc7, 0x00, 0x07,
		0xc7, 0x00, 0x0c,
		0x07, 0x01, 0x39,
		0x00
	};
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, get_req, sizeof(get_req));
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[17] == 0xfeU && tx[21] == 0x02U);
	off = 22U;
	assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0001U && tx[off + 3] == 54U);
	assert(memcmp(&tx[off + 4], "ZTEG17N6", 8) == 0);
	assert(memcmp(&tx[off + 4 + 38], "G100P-17N6", 10) == 0);
	off += 4U + 54U;
	assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0004U && tx[off + 3] == 26U);
	off += 4U + 26U;
	assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0007U && tx[off + 3] == 16U);
	assert(rd_be32(&tx[off + 4]) == 1U); /* HGU */
	off += 4U + 16U;
	assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x000cU && tx[off + 3] == 3U);
	off += 4U + 3U;
	assert(tx[off] == 0x07U && rd_be16(&tx[off + 1]) == 0x0139U && tx[off + 3] == 4U);
	assert(rd_be32(&tx[off + 4]) == 2U); /* aFECAbility = Supported */

	/* 7. CTC Extended Variable Set: 0x37 context echo + Port VLAN c7/0021 Tag VID 1213 */
	static const uint8_t set_req[] = {
		0x11, 0x11, 0x11, 0x03,
		0x37, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x01,
		0xc7, 0x00, 0x21, 0x05, 0x01, 0x81, 0x00, 0x04, 0xbd,
		0x00
	};
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, set_req, sizeof(set_req));
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[17] == 0xfeU && tx[21] == 0x04U);
	assert(tx[22] == 0x37U && rd_be16(&tx[23]) == 0x0001U && tx[25] == 0x04U);
	assert(tx[30] == 0xc7U && rd_be16(&tx[31]) == 0x0021U && tx[33] == 0x80U);
	assert(ctx->flow_count == 1U && ctx->vlan_rule_count == 1U);
	assert(ctx->flows[0].uni_vid == 1213U && ctx->flows[0].ani_vid == 1213U);
	assert(ctx->unicast_vid_cnt == 1U && ctx->unicast_vids[0] == 1213U);

	/* 8. Periodic keepalive carries cached Remote Info TLV (0x02) */
	g_fake_now_ms += 1500ULL;
	zte_oam_periodic(ctx, g_fake_now_ms);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(rd_be16(&tx[15]) == 0x0050U && tx[17] == 0x00U);
	assert(tx[18 + 16] == 0x02U && tx[18 + 17] == 16U);

	/* 9. Per-port (0x36/0x37) isolation: Port 1 vs Port 2 vs untouched Port 3 */
	static const uint8_t set_ports[] = {
		0x11, 0x11, 0x11, 0x03,
		0x37, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x01,
		0xc7, 0x00, 0x12, 0x01, 0x01, /* Port 1 EthPortPause = 1 */
		0x09, 0x00, 0x05, 0x04, 0x00, 0x00, 0x00, 0x01, /* Port 1 PHY = Deactivated */
		0x37, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x02,
		0xc7, 0x00, 0x12, 0x01, 0x00, /* Port 2 EthPortPause = 0 */
		0x09, 0x00, 0x05, 0x04, 0x00, 0x00, 0x00, 0x02, /* Port 2 PHY = Activated */
		0xc7, 0x00, 0x21, 0x05, 0x01, 0x81, 0x00, 0x00, 0xc8, /* Port 2 Tag VID 200 */
		0x00
	};
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, set_ports, sizeof(set_ports));
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[21] == 0x04U);

	/* GET Port 1 via CTC 2.0 (0x36), Port 2 & untouched Port 3 via 0x37 */
	static const uint8_t get_ports[] = {
		0x11, 0x11, 0x11, 0x01,
		0x36, 0x00, 0x01, 0x01, 0x01,
		0xc7, 0x00, 0x12,
		0xc7, 0x00, 0x11,
		0x07, 0x00, 0x25,
		0xc7, 0x00, 0x21,
		0x37, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x02,
		0xc7, 0x00, 0x12,
		0xc7, 0x00, 0x11,
		0x07, 0x00, 0x25,
		0xc7, 0x00, 0x21,
		0x37, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x03,
		0xc7, 0x00, 0x21,
		0x00
	};
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, get_ports, sizeof(get_ports));
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	off = 22U;
	/* Port 1 echo (5B): pause=1, link=Down(0), phy=Deactivated(1), vlan=Tag 1213 */
	assert(tx[off] == 0x36U && tx[off + 3] == 1U && tx[off + 4] == 1U); off += 5U;
	assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0012U && tx[off + 3] == 1U && tx[off + 4] == 1U); off += 5U;
	assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0011U && tx[off + 3] == 1U && tx[off + 4] == 0U); off += 5U;
	assert(tx[off] == 0x07U && rd_be16(&tx[off + 1]) == 0x0025U && tx[off + 3] == 4U && rd_be32(&tx[off + 4]) == 1U); off += 8U;
	assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0021U && tx[off + 3] == 5U && (rd_be16(&tx[off + 7]) & 0x0fffU) == 1213U); off += 9U;
	/* Port 2 echo (8B): pause=0, link=Up(1), phy=Activated(2), vlan=Tag 200 */
	assert(tx[off] == 0x37U && tx[off + 3] == 4U && tx[off + 7] == 2U); off += 8U;
	assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0012U && tx[off + 3] == 1U && tx[off + 4] == 0U); off += 5U;
	assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0011U && tx[off + 3] == 1U && tx[off + 4] == 1U); off += 5U;
	assert(tx[off] == 0x07U && rd_be16(&tx[off + 1]) == 0x0025U && tx[off + 3] == 4U && rd_be32(&tx[off + 4]) == 2U); off += 8U;
	assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0021U && tx[off + 3] == 5U && (rd_be16(&tx[off + 7]) & 0x0fffU) == 200U); off += 9U;
	/* Untouched Port 3: Transparent (1B 0x00), no cross-port leakage */
	assert(tx[off] == 0x37U && tx[off + 3] == 4U && tx[off + 7] == 3U); off += 8U;
	assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0021U && tx[off + 3] == 1U && tx[off + 4] == 0U);

	/* 10. MulticastControl: incremental Add + dedup + capacity cap (0x87) + single-entry Delete */
	static const uint8_t mc_e1[10] = { 0x00, 0x01, 0x01, 0x00, 0x5e, 0x00, 0x01, 0x01, 0x00, 50 };
	static const uint8_t mc_e2[10] = { 0x00, 0x01, 0x01, 0x00, 0x5e, 0x00, 0x01, 0x02, 0x00, 60 };
	uint8_t mc_set[32];
	mc_set[0] = 0x11U; mc_set[1] = 0x11U; mc_set[2] = 0x11U; mc_set[3] = 0x03U;
	mc_set[4] = 0xc7U; mc_set[5] = 0x00U; mc_set[6] = 0x44U; mc_set[7] = 13U;
	mc_set[8] = 0x01U; mc_set[9] = 0x01U; mc_set[10] = 1U;
	memcpy(&mc_set[11], mc_e1, 10); mc_set[21] = 0x00U;
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, mc_set, 22U);
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[25] == 0x80U);

	/* Second 1-entry Add merges with mc_e1 */
	memcpy(&mc_set[11], mc_e2, 10);
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, mc_set, 22U);
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[25] == 0x80U);

	/* Duplicate Add of mc_e1 deduplicates cleanly */
	memcpy(&mc_set[11], mc_e1, 10);
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, mc_set, 22U);
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[25] == 0x80U);

	static const uint8_t get_mc[] = { 0x11, 0x11, 0x11, 0x01, 0xc7, 0x00, 0x44, 0x00 };
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, get_mc, sizeof(get_mc));
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[25] == 23U && tx[26] == 0x03U && tx[27] == 0x01U && tx[28] == 2U);
	assert(memcmp(&tx[29], mc_e1, 10) == 0 && memcmp(&tx[39], mc_e2, 10) == 0);

	/* Delete single record mc_e1 from 2-entry table leaves only mc_e2 */
	mc_set[8] = 0x00U; /* Del */
	memcpy(&mc_set[11], mc_e1, 10);
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, mc_set, 22U);
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[25] == 0x80U);

	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, get_mc, sizeof(get_mc));
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[25] == 13U && tx[26] == 0x03U && tx[27] == 0x01U && tx[28] == 1U);
	assert(memcmp(&tx[29], mc_e2, 10) == 0);

	/* Fill to 12 entries (120B <= 124B), then 13th entry returns NO_RESOURCE (0x87) */
	mc_set[8] = 0x01U; /* Add */
	for (uint8_t idx = 3U; idx <= 13U; idx++) {
		uint8_t rec[10] = { 0x00, 0x01, 0x01, 0x00, 0x5e, 0x00, 0x02, idx, 0x00, 80 };
		memcpy(&mc_set[11], rec, 10);
		rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, mc_set, 22U);
		zte_oam_process_frame(ctx, rx, rx_len);
		tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
		assert(tx[25] == 0x80U);
	}
	{
		uint8_t over[10] = { 0x00, 0x01, 0x01, 0x00, 0x5e, 0x00, 0x02, 0xff, 0x00, 81 };
		memcpy(&mc_set[11], over, 10);
		rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, mc_set, 22U);
		zte_oam_process_frame(ctx, rx, rx_len);
		tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
		assert(tx[25] == 0x87U);
	}

	/* 11. Port VLAN >96B (101B = mode 2 with 12 translation pairs) full readback */
	uint8_t vlan101[101];
	uint8_t set_v101[128];
	vlan101[0] = 0x02U;
	vlan101[1] = 0x81U; vlan101[2] = 0x00U; vlan101[3] = 0x00U; vlan101[4] = 0x01U;
	for (uint16_t i = 0; i < 12U; i++) {
		size_t o = 5U + (size_t)i * 8U;
		uint16_t uv = (uint16_t)(100U + i);
		uint16_t av = (uint16_t)(200U + i);
		vlan101[o + 0] = 0x81U; vlan101[o + 1] = 0x00U;
		vlan101[o + 2] = (uint8_t)(uv >> 8); vlan101[o + 3] = (uint8_t)(uv & 0xffU);
		vlan101[o + 4] = 0x81U; vlan101[o + 5] = 0x00U;
		vlan101[o + 6] = (uint8_t)(av >> 8); vlan101[o + 7] = (uint8_t)(av & 0xffU);
	}
	off = 0U;
	set_v101[off++] = 0x11U; set_v101[off++] = 0x11U; set_v101[off++] = 0x11U; set_v101[off++] = 0x03U;
	set_v101[off++] = 0x37U; set_v101[off++] = 0x00U; set_v101[off++] = 0x01U; set_v101[off++] = 0x04U;
	set_v101[off++] = 0x01U; set_v101[off++] = 0x00U; set_v101[off++] = 0x00U; set_v101[off++] = 0x01U;
	set_v101[off++] = 0xc7U; set_v101[off++] = 0x00U; set_v101[off++] = 0x21U; set_v101[off++] = 101U;
	memcpy(&set_v101[off], vlan101, 101U); off += 101U;
	set_v101[off++] = 0x00U;
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, set_v101, off);
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[33] == 0x80U);

	static const uint8_t get_p1_vlan[] = {
		0x11, 0x11, 0x11, 0x01,
		0x37, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x01,
		0xc7, 0x00, 0x21,
		0x00
	};
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, get_p1_vlan, sizeof(get_p1_vlan));
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[33] == 101U);
	assert(memcmp(&tx[34], vlan101, 101U) == 0);

	/* 12. Peer-initiated OAM rediscovery (flags=0x0008) wipes flows & CTC cache */
	memset(body, 0, sizeof(body));
	memcpy(body, olt_local_tlv, 16);
	rx_len = build_olt_oam(rx, 0x0008U, 0x00U, body, 17);
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(ctx->flow_count == 0U && ctx->unicast_vid_cnt == 0U && ctx->mcast_vid_cnt == 0U);

	/* Subsequent GET Port 1 VLAN & MulticastControl reflect clean reset state */
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, get_p1_vlan, sizeof(get_p1_vlan));
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[33] == 1U && tx[34] == 0x00U);

	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, get_mc, sizeof(get_mc));
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[25] == 3U && tx[26] == 0x03U && tx[28] == 0U);

	/* 13. 0xC7/0x0044 Add / individual Del / cnt=0 Del / Clear all mark datapath_dirty */
	ctx->datapath_dirty = false;
	ctx->datapath_due_ms = 0ULL;
	g_fake_now_ms = 20000ULL;
	mc_set[8] = 0x01U; /* Add mc_e1 */
	memcpy(&mc_set[11], mc_e1, 10);
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, mc_set, 22U);
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[25] == 0x80U);
	assert(ctx->datapath_dirty && ctx->datapath_due_ms == g_fake_now_ms + 100ULL);

	ctx->datapath_dirty = false;
	ctx->datapath_due_ms = 0ULL;
	g_fake_now_ms = 20100ULL;
	mc_set[8] = 0x00U; /* Individual Delete mc_e1 */
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, mc_set, 22U);
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[25] == 0x80U);
	assert(ctx->datapath_dirty && ctx->datapath_due_ms == g_fake_now_ms + 100ULL);

	/* Re-add mc_e2 then Delete with count=0 clears table and marks datapath_dirty */
	mc_set[8] = 0x01U;
	memcpy(&mc_set[11], mc_e2, 10);
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, mc_set, 22U);
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[25] == 0x80U);

	ctx->datapath_dirty = false;
	ctx->datapath_due_ms = 0ULL;
	g_fake_now_ms = 20200ULL;
	{
		static const uint8_t mc_del_zero[] = {
			0x11, 0x11, 0x11, 0x03,
			0xc7, 0x00, 0x44, 0x03, 0x00, 0x01, 0x00,
			0x00
		};
		rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, mc_del_zero, sizeof(mc_del_zero));
		zte_oam_process_frame(ctx, rx, rx_len);
		tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
		assert(tx[25] == 0x80U);
		assert(ctx->datapath_dirty && ctx->datapath_due_ms == g_fake_now_ms + 100ULL);
	}
	rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, get_mc, sizeof(get_mc));
	zte_oam_process_frame(ctx, rx, rx_len);
	tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
	assert(tx[25] == 3U && tx[28] == 0U);

	/* Clear (0x02) marks datapath_dirty */
	ctx->datapath_dirty = false;
	ctx->datapath_due_ms = 0ULL;
	g_fake_now_ms = 20300ULL;
	{
		static const uint8_t mc_clear[] = {
			0x11, 0x11, 0x11, 0x03,
			0xc7, 0x00, 0x44, 0x01, 0x02,
			0x00
		};
		rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, mc_clear, sizeof(mc_clear));
		zte_oam_process_frame(ctx, rx, rx_len);
		tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
		assert(tx[25] == 0x80U);
		assert(ctx->datapath_dirty && ctx->datapath_due_ms == g_fake_now_ms + 100ULL);
	}

	/* 14. 0xC7/0x0042 MulticastTagOper: mode 0/1 strict w==1, mode 2 accepts 1+4N and 2+4N */
	{
		static const uint8_t tag_bad_m0[] = {
			0x11, 0x11, 0x11, 0x03,
			0xc7, 0x00, 0x42, 0x02, 0x00, 0x00, /* mode 0 with w=2 -> 0x86 */
			0xc7, 0x00, 0x42, 0x02, 0x01, 0x00, /* mode 1 with w=2 -> 0x86 */
			0xc7, 0x00, 0x42, 0x02, 0x02, 0x00, /* mode 2 with w=2 -> 0x86 */
			0xc7, 0x00, 0x42, 0x06, 0x02, 0x02, 0x00, 77, 0x00, 99, /* count mismatch -> 0x86 */
			0xc7, 0x00, 0x42, 0x01, 0x01, /* mode 1 with w=1 -> 0x80 */
			0x00
		};
		rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, tag_bad_m0, sizeof(tag_bad_m0));
		zte_oam_process_frame(ctx, rx, rx_len);
		tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
		assert(tx[25] == 0x86U);
		assert(tx[29] == 0x86U);
		assert(tx[33] == 0x86U);
		assert(tx[37] == 0x86U);
		assert(tx[41] == 0x80U);
	}
	{
		/* Mode 2 count-prefixed 2+4N payload: [0x02][cnt=1][mvid=77][uvid=99] */
		static const uint8_t tag_2_4n[] = {
			0x11, 0x11, 0x11, 0x03,
			0x37, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x01,
			0xc7, 0x00, 0x42, 0x06, 0x02, 0x01, 0x00, 77, 0x00, 99,
			0x00
		};
		static const uint8_t get_tag_p1[] = {
			0x11, 0x11, 0x11, 0x01,
			0x37, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x01,
			0xc7, 0x00, 0x42,
			0x00
		};
		ctx->mcast_vid_cnt = 0U;
		rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, tag_2_4n, sizeof(tag_2_4n));
		zte_oam_process_frame(ctx, rx, rx_len);
		tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
		assert(tx[33] == 0x80U);
		assert(ctx->mcast_vid_cnt == 1U && ctx->mcast_vids[0] == 77U);

		rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, get_tag_p1, sizeof(get_tag_p1));
		zte_oam_process_frame(ctx, rx, rx_len);
		tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
		assert(tx[33] == 6U && tx[34] == 0x02U && tx[35] == 0x01U);
		assert(rd_be16(&tx[36]) == 77U && rd_be16(&tx[38]) == 99U);
	}

	/* 15. 0x09/0x000b guards sel.valid & w==0x80; invalid 0x37/0x36 rejects per-port GET/SET */
	{
		static const uint8_t act_ok_and_bad[] = {
			0x11, 0x11, 0x11, 0x03,
			0x37, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x01, /* valid port 1 */
			0x09, 0x00, 0x0b, 0x80,                         /* valid w=0x80 -> 0x80 */
			0x09, 0x00, 0x0b, 0x86,                         /* non-0x80 ind -> skipped */
			0x09, 0x00, 0x0b, 0x04, 0x00, 0x00, 0x00, 0x01, /* non-empty payload -> 0x86 */
			0x37, 0x00, 0x01, 0x04, 0x05, 0x00, 0x00, 0x01, /* invalid PortType=0x05 */
			0x09, 0x00, 0x0b, 0x80,                         /* invalid port -> 0x86 */
			0xc7, 0x00, 0x42, 0x01, 0x00,                   /* invalid port -> 0x86 */
			0xc7, 0x00, 0x44, 0x01, 0x02,                   /* invalid port -> 0x86 */
			0x00
		};
		rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, act_ok_and_bad, sizeof(act_ok_and_bad));
		zte_oam_process_frame(ctx, rx, rx_len);
		tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
		off = 22U;
		assert(tx[off] == 0x37U && tx[off + 3] == 4U); off += 8U;
		assert(tx[off] == 0x09U && rd_be16(&tx[off + 1]) == 0x000bU && tx[off + 3] == 0x80U); off += 4U;
		/* w=0x86 was skipped; next entry is w=4 rejected with 0x86 */
		assert(tx[off] == 0x09U && rd_be16(&tx[off + 1]) == 0x000bU && tx[off + 3] == 0x86U); off += 4U;
		assert(tx[off] == 0x37U && tx[off + 3] == 4U && tx[off + 4] == 0x05U); off += 8U;
		assert(tx[off] == 0x09U && rd_be16(&tx[off + 1]) == 0x000bU && tx[off + 3] == 0x86U); off += 4U;
		assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0042U && tx[off + 3] == 0x86U); off += 4U;
		assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0044U && tx[off + 3] == 0x86U);
	}
	{
		static const uint8_t get_invalid_port[] = {
			0x11, 0x11, 0x11, 0x01,
			0x36, 0x00, 0x01, 0x01, 0x40, /* port 64 > max -> invalid */
			0xc7, 0x00, 0x12,
			0xc7, 0x00, 0x13,
			0xc7, 0x00, 0x16,
			0xc7, 0x00, 0x21,
			0x00
		};
		rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, get_invalid_port, sizeof(get_invalid_port));
		zte_oam_process_frame(ctx, rx, rx_len);
		tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
		off = 22U;
		assert(tx[off] == 0x36U && tx[off + 3] == 1U); off += 5U;
		assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0012U && tx[off + 3] == 0x86U); off += 4U;
		assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0013U && tx[off + 3] == 0x86U); off += 4U;
		assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0016U && tx[off + 3] == 0x86U); off += 4U;
		assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0021U && tx[off + 3] == 0x86U);
	}

	/* 16. 0xC7/0x0005 OpticalTransceiverDiagnosis: fallback, all-zero guard, and live DDM (-40 dBm raw<=1 floor) */
	{
		static const uint8_t get_ddm[] = { 0x11, 0x11, 0x11, 0x01, 0xc7, 0x00, 0x05, 0x00 };

		g_mock_ddm_ok = false;
		rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, get_ddm, sizeof(get_ddm));
		zte_oam_process_frame(ctx, rx, rx_len);
		tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
		assert(tx[25] == 10U && rd_be16(&tx[26]) == 45U * 256U && rd_be16(&tx[34]) == 100U);

		g_mock_ddm_ok = true;
		memset(g_mock_ddm_raw, 0, sizeof(g_mock_ddm_raw));
		rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, get_ddm, sizeof(get_ddm));
		zte_oam_process_frame(ctx, rx, rx_len);
		tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
		assert(tx[25] == 10U && rd_be16(&tx[26]) == 45U * 256U); /* all-zero falls back */

		/* Live DDM with rx_raw=1 (-40.0 dBm floor) */
		static const uint8_t live_a2[10] = {
			0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x01
		};
		memcpy(g_mock_ddm_raw, live_a2, 10U);
		rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, get_ddm, sizeof(get_ddm));
		zte_oam_process_frame(ctx, rx, rx_len);
		tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
		assert(tx[25] == 10U && memcmp(&tx[26], live_a2, 10U) == 0);
		g_mock_ddm_ok = false;
	}

	/* 17. Additional CTC 3.0 GET leaves (0x000e, 0x000f, 0x0013, 0x0016) */
	{
		static const uint8_t get_ext[] = {
			0x11, 0x11, 0x11, 0x01,
			0xc7, 0x00, 0x0e,
			0xc7, 0x00, 0x0f,
			0xc7, 0x00, 0x13,
			0xc7, 0x00, 0x16,
			0x00
		};
		rx_len = build_olt_oam(rx, 0x0050U, 0xfeU, get_ext, sizeof(get_ext));
		zte_oam_process_frame(ctx, rx, rx_len);
		tx_len = read_tx_frame(fds[1], tx, sizeof(tx));
		off = 22U;
		assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x000eU && tx[off + 3] == 7U); off += 11U;
		assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x000fU && tx[off + 3] == 4U); off += 8U;
		assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0013U && tx[off + 3] == 1U && tx[off + 4] == 0U); off += 5U;
		assert(tx[off] == 0xc7U && rd_be16(&tx[off + 1]) == 0x0016U && tx[off + 3] == 1U && tx[off + 4] == 0U);
	}

	close(fds[0]);
	close(fds[1]);
	free(ctx);
	return 0;
}
