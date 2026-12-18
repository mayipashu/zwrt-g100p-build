/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Zero-copy C11 SeqLock mmap shared telemetry page (/var/run/zte-pon.shm)
 * shared between zte-pond (single writer) and /usr/lib/rpcd/zte-pon.so
 * (lock-free readers in rpcd, 0 fork/exec, <0.2ms ubus RPC latency).
 *
 * Pure <stdint.h> / <stdbool.h> ABI — zero kernel UAPI header dependencies.
 */
#ifndef ZTE_PON_SHM_H
#define ZTE_PON_SHM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define ZTE_PON_SHM_MAGIC		0x5a504f4eU /* "ZPON" */
#define ZTE_PON_SHM_VERSION		4U
#define ZTE_PON_SHM_PATH		"/var/run/zte-pon.shm"

#define ZTE_PON_SHM_HIST_LEN		60U
#define ZTE_PON_SHM_MAX_PORTS		6U
#define ZTE_PON_SHM_MAX_VLANS		8U
#define ZTE_PON_SHM_MAX_FLOWS		16U
#define ZTE_PON_SHM_MAX_L2BR		4U
#define ZTE_PON_SHM_DBM_INVALID		((int16_t)-32768)

/* The former pad_drv byte is zero for existing v4 producers. */
#define ZTE_EPON_FEC_VALID 0x80U
#define ZTE_EPON_FEC_RX    0x01U
#define ZTE_EPON_FEC_TX    0x02U

/* pad_tail in v4. Only publish link states that the driver supplied. */
#define ZTE_ZX201_READY_VALID  0x01U
#define ZTE_ZX201_CPU_VALID    0x02U
#define ZTE_ZX201_PHY_VALID    0x04U
#define ZTE_ZX201_XMAC3_VALID  0x08U
#define ZTE_ZX201_XMAC3_UP     0x10U
#define ZTE_ZX201_SPI_LINKS    0x20U
#define ZTE_ZX201_LAN1_INDEX   1U

/* Reuse the zeroed v4 pad_fttr. Old producers did not measure ONU counts.
 * SPI SerDes and GPON initialization do not imply TX or registration. */
#define ZTE_FTTR_COUNTS_VALID  0x0001U
#define ZTE_FTTR_TX_VALID      0x0002U
#define ZTE_FTTR_SERDES_VALID  0x0004U
#define ZTE_FTTR_ENABLED       0x0008U
#define ZTE_FTTR_PLL_LOCKED    0x0010U
#define ZTE_FTTR_RX_LOS        0x0020U
#define ZTE_FTTR_CDR_LOCKED    0x0040U
#define ZTE_FTTR_GPON_VALID    0x0080U
#define ZTE_FTTR_URXR_DONE     0x0100U
#define ZTE_FTTR_UDBR_DONE     0x0200U
#define ZTE_FTTR_READY_VALID   0x0400U

struct zte_pon_shm_port {
	char     name[8];
	char     cap[12];
	char     duplex[12];
	char     operstate[12];
	uint8_t  present;
	uint8_t  up;
	uint16_t pad0;
	int32_t  speed_mbps;
	uint64_t rx_bytes;
	uint64_t tx_bytes;
	uint64_t rx_bps;
	uint64_t tx_bps;
};

struct zte_pon_shm_vlan {
	char     name[24];
	char     operstate[12];
	uint8_t  present;
	uint8_t  carrier;
	uint16_t vid;
	uint64_t rx_packets;
	uint64_t rx_bytes;
	uint64_t tx_packets;
	uint64_t tx_bytes;
};

struct zte_pon_shm_flow {
	uint16_t alloc_id;
	uint16_t gem_id;
	uint16_t uni_vid;
	uint16_t ani_vid;
	uint8_t  vlan_act;
	uint8_t  pbit_mask;
	uint8_t  multicast;
	uint8_t  aes_enable;
};

struct zte_pon_shm_l2br_slot {
	uint8_t  active;
	uint8_t  vlan_filtered;
	uint8_t  vlan_act;
	uint8_t  pon_pcp;
	uint16_t uni_vid;
	uint16_t wire_vid;
	uint16_t mcast_vid;
	uint16_t lan_vid;
	uint16_t gem_id;
	uint16_t usch_qid;
	uint16_t fdb_learned;
	uint16_t fdb_hw_active;
	uint32_t rx_pkts;
	uint32_t tx_pkts;
	char     bridge[16];
	char     pon_ifname[16];
	char     mcast_ifname[16];
	char     lan_ports[48];
};

struct zte_pon_shm {
	/* Cacheline 0: SeqLock & adaptive viewer heartbeat */
	uint32_t seq;              /* Odd = writing, Even = consistent snapshot */
	uint32_t magic;            /* ZTE_PON_SHM_MAGIC */
	uint32_t version;          /* ZTE_PON_SHM_VERSION */
	uint32_t static_gen;       /* Incremented only when identity/flows/topology change */
	uint64_t mono_ms;          /* Writer monotonic timestamp (ms) */
	uint64_t last_viewer_ms;   /* Atomically updated by rpcd reader on UI tick */
	uint32_t sample_interval_ms;
	uint32_t pid;

	/* Kernel /dev/zte-pon driver state */
	uint8_t  drv_present;
	uint8_t  pon_mode_id;
	uint8_t  onu_state_num;
	uint8_t  initialized;
	uint8_t  tx_enabled;
	uint8_t  rx_los;
	uint8_t  bosa_opsd;
	uint8_t  pll_locked;
	uint8_t  cdr_locked;
	uint8_t  ds_synced;
	uint8_t  keys_derived;
	uint8_t  omci_mic_verified;
	uint8_t  service_ready;
	uint8_t  regid_set;
	uint8_t  loid_auth_status;
	uint8_t  omci_tx_mode;
	uint8_t  omci_ik_mode;
	uint8_t  epon_fec_flags;
	uint16_t onu_id;
	uint32_t eqd;
	uint32_t drv_flow_count;
	uint32_t ploam_rx_cnt;
	uint32_t ploam_tx_cnt;
	uint32_t omci_rx_cnt;
	uint32_t omci_tx_cnt;
	uint32_t omci_fifo_recoveries;
	uint32_t deactivate_cnt;
	uint32_t disable_sn_cnt;
	uint32_t o5_stall_recoveries;
	uint32_t ugem_omcc_tx_pkts;
	uint64_t irq_cnt;
	char     mode_str[16];
	char     onu_state_str[28];
	char     onu_id_str[20];
	char     pon_netdev[16];
	char     active_sn[20];
	char     active_loid[28];
	char     pon_tag_hex[20];
	char     serdes_seq[24];
	char     init_stage[20];

	/* zte-pond control plane summary */
	uint8_t  pond_channel_avail;
	uint8_t  pond_loid_cfg;
	uint8_t  pond_enh_sec;
	uint8_t  pond_enh_state;
	uint8_t  pond_msk_active;
	uint8_t  pond_omcc_ver;
	int16_t  pond_auth_status;
	uint16_t active_alloc_id;
	uint16_t active_gem_id;
	uint16_t mib_count;
	uint16_t tcont_count;
	uint16_t gem_port_count;
	uint16_t vlan_rule_count;
	uint8_t  vlan_id_cnt;
	uint8_t  mcast_vid_cnt;
	uint16_t vlan_ids[16];
	uint16_t mcast_vids[16];
	uint64_t pond_rx_msgs;
	uint64_t pond_tx_msgs;
	uint64_t pond_parse_errs;
	char     pond_version[16];
	char     pond_protocol[8];
	char     pond_state[24];
	char     pond_auth_meaning[24];
	char     pond_enh_mode[12];
	char     olt_vendor_id[8];
	char     olt_equip_id[24];
	char     olt_version[18];

	/* Factory TAGH0201 read-only identity (redacted: never stores passwords) */
	uint8_t  fac_has_loid_pw;
	uint8_t  fac_has_regid;
	uint16_t pad_fac;
	char     fac_param_part[16];
	char     fac_model[48];
	char     fac_hw_ver[20];
	char     fac_sn[20];
	char     fac_vendor_id[8];
	char     fac_vssn[16];
	char     fac_mac[20];
	char     fac_loid[28];

	/* Upstream BOSA SFF-8472 optical DDM + 60-point circular sparkline ring */
	uint8_t  opt_valid_ddm;
	uint8_t  opt_calib_busy;
	uint16_t opt_ring_head;    /* Next write index (0..59) */
	uint16_t opt_ring_count;   /* Valid samples (0..60) */
	uint16_t pad_opt;
	uint32_t opt_calib_bytes;
	int32_t  opt_temp_x100;    /* 0.01 degC */
	int32_t  opt_vcc_mv;       /* 0.001 V */
	int32_t  opt_bias_ua10;    /* 0.01 mA */
	int32_t  opt_tx_dbm_x100;  /* 0.01 dBm */
	int32_t  opt_rx_dbm_x100;  /* 0.01 dBm */
	int16_t  rx_dbm_ring[ZTE_PON_SHM_HIST_LEN]; /* 0.01 dBm, ZTE_PON_SHM_DBM_INVALID = empty */
	int16_t  tx_dbm_ring[ZTE_PON_SHM_HIST_LEN];
	char     opt_i2c_bus[12];
	char     opt_chip[16];
	char     opt_calib_part[16];
	char     opt_calib_status[24];
	char     opt_a2_status[16];

	/* FTTR Downstream Mini-OLT (ZX279201 + UX3326S @ i2c-1 0x60) */
	uint8_t  fttr_present;
	uint8_t  fttr_zx201_ready;
	uint8_t  fttr_pon_abs;
	uint8_t  fttr_bob_rst_n;
	uint8_t  fttr_tx_disable;
	uint8_t  fttr_ctrl_en;
	uint8_t  fttr_bosa_present;
	uint8_t  fttr_bosa_calibrated;
	uint8_t  fttr_bosa_valid_ddm;
	uint8_t  fttr_bosa_bus;
	uint16_t fttr_bosa_addr;
	uint32_t fttr_zx201_chip_id;
	uint32_t fttr_die_temp_raw;
	uint32_t fttr_onu_online;
	uint32_t fttr_onu_total;
	int32_t  fttr_temp_x100;
	int32_t  fttr_vcc_mv;
	int32_t  fttr_bias_ua10;
	int32_t  fttr_tx_dbm_x100;
	int32_t  fttr_rx_dbm_x100;
	uint8_t  fttr_raw_ddm[10];
	uint16_t fttr_flags;
	char     fttr_mode[24];
	char     fttr_phase[24];
	char     fttr_bosa_chip[16];
	char     fttr_calib_part[24];

	/* NPU Hardware Offload, FullCone NAT & SoC System Telemetry */
	uint8_t  npu_flow_offload;
	uint8_t  npu_flow_offload_hw;
	uint8_t  npu_fullcone;
	uint8_t  npu_fullcone_active;
	uint8_t  npu_ready;
	uint8_t  npu_qos_enabled;
	uint8_t  npu_l2br_armed;
	uint8_t  npu_zx201_ready;
	uint8_t  npu_zx201_10g_link;
	uint8_t  npu_zx201_phy_link;
	uint16_t npu_api;
	uint32_t npu_seddr_mb;
	uint32_t npu_ddr_mb;
	uint32_t npu_zcam_used;
	uint32_t npu_conntrack_total;
	uint32_t npu_conntrack_offload;
	char     npu_tcp_cc[16];
	char     npu_wan_ports[32];
	char     npu_zx201_id[16];

	uint32_t sys_cpu_cur_khz;
	uint32_t sys_cpu_max_khz;
	int32_t  sys_temp_cpu_x10;    /* 0.1 degC, -1000 = unavailable */
	int32_t  sys_temp_wifi24_x10;
	int32_t  sys_temp_wifi5_x10;
	uint32_t sys_mem_total_kb;
	uint32_t sys_mem_used_kb;
	uint32_t sys_mem_avail_kb;
	uint32_t sys_zram_total_kb;
	uint32_t sys_zram_used_kb;
	uint32_t sys_uptime_sec;
	char     sys_cpu_gov[20];
	char     sys_load1[12];

	/* Physical 6-port matrix (pon, lan1..lan5) + PON VLANs + Flows + D-13 L2BR */
	uint8_t  port_count;
	uint8_t  vlan_count;
	uint8_t  flow_count;
	uint8_t  l2br_supported;
	uint8_t  l2br_ppu_armed;
	uint8_t  l2br_slot_count;
	uint16_t l2br_fdb_hw;
	uint16_t l2br_fdb_used;
	uint16_t npu_zx201_flags;
	uint32_t l2br_pon_rx_pkts;
	uint32_t l2br_pon_tx_pkts;
	struct zte_pon_shm_port      ports[ZTE_PON_SHM_MAX_PORTS];
	struct zte_pon_shm_vlan      vlans[ZTE_PON_SHM_MAX_VLANS];
	struct zte_pon_shm_flow      flows[ZTE_PON_SHM_MAX_FLOWS];
	struct zte_pon_shm_l2br_slot l2br_slots[ZTE_PON_SHM_MAX_L2BR];
};

/* Frozen v4: fail in every build, not just in the host parity harness. */
_Static_assert(ZTE_PON_SHM_VERSION == 4U, "unexpected SHM version");
#define SHM_OFFSET(t, f, n) _Static_assert(offsetof(struct t, f) == n, #t "." #f)
_Static_assert(sizeof(struct zte_pon_shm_port) == 88 && _Alignof(struct zte_pon_shm_port) == 8, "zte_pon_shm_port");
SHM_OFFSET(zte_pon_shm_port, name, 0);
SHM_OFFSET(zte_pon_shm_port, cap, 8);
SHM_OFFSET(zte_pon_shm_port, duplex, 20);
SHM_OFFSET(zte_pon_shm_port, operstate, 32);
SHM_OFFSET(zte_pon_shm_port, present, 44);
SHM_OFFSET(zte_pon_shm_port, up, 45);
SHM_OFFSET(zte_pon_shm_port, pad0, 46);
SHM_OFFSET(zte_pon_shm_port, speed_mbps, 48);
SHM_OFFSET(zte_pon_shm_port, rx_bytes, 56);
SHM_OFFSET(zte_pon_shm_port, tx_bytes, 64);
SHM_OFFSET(zte_pon_shm_port, rx_bps, 72);
SHM_OFFSET(zte_pon_shm_port, tx_bps, 80);
_Static_assert(sizeof(struct zte_pon_shm_vlan) == 72 && _Alignof(struct zte_pon_shm_vlan) == 8, "zte_pon_shm_vlan");
SHM_OFFSET(zte_pon_shm_vlan, name, 0);
SHM_OFFSET(zte_pon_shm_vlan, operstate, 24);
SHM_OFFSET(zte_pon_shm_vlan, present, 36);
SHM_OFFSET(zte_pon_shm_vlan, carrier, 37);
SHM_OFFSET(zte_pon_shm_vlan, vid, 38);
SHM_OFFSET(zte_pon_shm_vlan, rx_packets, 40);
SHM_OFFSET(zte_pon_shm_vlan, rx_bytes, 48);
SHM_OFFSET(zte_pon_shm_vlan, tx_packets, 56);
SHM_OFFSET(zte_pon_shm_vlan, tx_bytes, 64);
_Static_assert(sizeof(struct zte_pon_shm_flow) == 12 && _Alignof(struct zte_pon_shm_flow) == 2, "zte_pon_shm_flow");
SHM_OFFSET(zte_pon_shm_flow, alloc_id, 0);
SHM_OFFSET(zte_pon_shm_flow, gem_id, 2);
SHM_OFFSET(zte_pon_shm_flow, uni_vid, 4);
SHM_OFFSET(zte_pon_shm_flow, ani_vid, 6);
SHM_OFFSET(zte_pon_shm_flow, vlan_act, 8);
SHM_OFFSET(zte_pon_shm_flow, pbit_mask, 9);
SHM_OFFSET(zte_pon_shm_flow, multicast, 10);
SHM_OFFSET(zte_pon_shm_flow, aes_enable, 11);
_Static_assert(sizeof(struct zte_pon_shm_l2br_slot) == 124 && _Alignof(struct zte_pon_shm_l2br_slot) == 4, "zte_pon_shm_l2br_slot");
SHM_OFFSET(zte_pon_shm_l2br_slot, active, 0);
SHM_OFFSET(zte_pon_shm_l2br_slot, vlan_filtered, 1);
SHM_OFFSET(zte_pon_shm_l2br_slot, vlan_act, 2);
SHM_OFFSET(zte_pon_shm_l2br_slot, pon_pcp, 3);
SHM_OFFSET(zte_pon_shm_l2br_slot, uni_vid, 4);
SHM_OFFSET(zte_pon_shm_l2br_slot, wire_vid, 6);
SHM_OFFSET(zte_pon_shm_l2br_slot, mcast_vid, 8);
SHM_OFFSET(zte_pon_shm_l2br_slot, lan_vid, 10);
SHM_OFFSET(zte_pon_shm_l2br_slot, gem_id, 12);
SHM_OFFSET(zte_pon_shm_l2br_slot, usch_qid, 14);
SHM_OFFSET(zte_pon_shm_l2br_slot, fdb_learned, 16);
SHM_OFFSET(zte_pon_shm_l2br_slot, fdb_hw_active, 18);
SHM_OFFSET(zte_pon_shm_l2br_slot, rx_pkts, 20);
SHM_OFFSET(zte_pon_shm_l2br_slot, tx_pkts, 24);
SHM_OFFSET(zte_pon_shm_l2br_slot, bridge, 28);
SHM_OFFSET(zte_pon_shm_l2br_slot, pon_ifname, 44);
SHM_OFFSET(zte_pon_shm_l2br_slot, mcast_ifname, 60);
SHM_OFFSET(zte_pon_shm_l2br_slot, lan_ports, 76);
_Static_assert(sizeof(struct zte_pon_shm) == 3224 && _Alignof(struct zte_pon_shm) == 8, "zte_pon_shm");
SHM_OFFSET(zte_pon_shm, seq, 0);
SHM_OFFSET(zte_pon_shm, magic, 4);
SHM_OFFSET(zte_pon_shm, version, 8);
SHM_OFFSET(zte_pon_shm, static_gen, 12);
SHM_OFFSET(zte_pon_shm, mono_ms, 16);
SHM_OFFSET(zte_pon_shm, last_viewer_ms, 24);
SHM_OFFSET(zte_pon_shm, sample_interval_ms, 32);
SHM_OFFSET(zte_pon_shm, pid, 36);
SHM_OFFSET(zte_pon_shm, drv_present, 40);
SHM_OFFSET(zte_pon_shm, pon_mode_id, 41);
SHM_OFFSET(zte_pon_shm, onu_state_num, 42);
SHM_OFFSET(zte_pon_shm, initialized, 43);
SHM_OFFSET(zte_pon_shm, tx_enabled, 44);
SHM_OFFSET(zte_pon_shm, rx_los, 45);
SHM_OFFSET(zte_pon_shm, bosa_opsd, 46);
SHM_OFFSET(zte_pon_shm, pll_locked, 47);
SHM_OFFSET(zte_pon_shm, cdr_locked, 48);
SHM_OFFSET(zte_pon_shm, ds_synced, 49);
SHM_OFFSET(zte_pon_shm, keys_derived, 50);
SHM_OFFSET(zte_pon_shm, omci_mic_verified, 51);
SHM_OFFSET(zte_pon_shm, service_ready, 52);
SHM_OFFSET(zte_pon_shm, regid_set, 53);
SHM_OFFSET(zte_pon_shm, loid_auth_status, 54);
SHM_OFFSET(zte_pon_shm, omci_tx_mode, 55);
SHM_OFFSET(zte_pon_shm, omci_ik_mode, 56);
SHM_OFFSET(zte_pon_shm, epon_fec_flags, 57);
SHM_OFFSET(zte_pon_shm, onu_id, 58);
SHM_OFFSET(zte_pon_shm, eqd, 60);
SHM_OFFSET(zte_pon_shm, drv_flow_count, 64);
SHM_OFFSET(zte_pon_shm, ploam_rx_cnt, 68);
SHM_OFFSET(zte_pon_shm, ploam_tx_cnt, 72);
SHM_OFFSET(zte_pon_shm, omci_rx_cnt, 76);
SHM_OFFSET(zte_pon_shm, omci_tx_cnt, 80);
SHM_OFFSET(zte_pon_shm, omci_fifo_recoveries, 84);
SHM_OFFSET(zte_pon_shm, deactivate_cnt, 88);
SHM_OFFSET(zte_pon_shm, disable_sn_cnt, 92);
SHM_OFFSET(zte_pon_shm, o5_stall_recoveries, 96);
SHM_OFFSET(zte_pon_shm, ugem_omcc_tx_pkts, 100);
SHM_OFFSET(zte_pon_shm, irq_cnt, 104);
SHM_OFFSET(zte_pon_shm, mode_str, 112);
SHM_OFFSET(zte_pon_shm, onu_state_str, 128);
SHM_OFFSET(zte_pon_shm, onu_id_str, 156);
SHM_OFFSET(zte_pon_shm, pon_netdev, 176);
SHM_OFFSET(zte_pon_shm, active_sn, 192);
SHM_OFFSET(zte_pon_shm, active_loid, 212);
SHM_OFFSET(zte_pon_shm, pon_tag_hex, 240);
SHM_OFFSET(zte_pon_shm, serdes_seq, 260);
SHM_OFFSET(zte_pon_shm, init_stage, 284);
SHM_OFFSET(zte_pon_shm, pond_channel_avail, 304);
SHM_OFFSET(zte_pon_shm, pond_loid_cfg, 305);
SHM_OFFSET(zte_pon_shm, pond_enh_sec, 306);
SHM_OFFSET(zte_pon_shm, pond_enh_state, 307);
SHM_OFFSET(zte_pon_shm, pond_msk_active, 308);
SHM_OFFSET(zte_pon_shm, pond_omcc_ver, 309);
SHM_OFFSET(zte_pon_shm, pond_auth_status, 310);
SHM_OFFSET(zte_pon_shm, active_alloc_id, 312);
SHM_OFFSET(zte_pon_shm, active_gem_id, 314);
SHM_OFFSET(zte_pon_shm, mib_count, 316);
SHM_OFFSET(zte_pon_shm, tcont_count, 318);
SHM_OFFSET(zte_pon_shm, gem_port_count, 320);
SHM_OFFSET(zte_pon_shm, vlan_rule_count, 322);
SHM_OFFSET(zte_pon_shm, vlan_id_cnt, 324);
SHM_OFFSET(zte_pon_shm, mcast_vid_cnt, 325);
SHM_OFFSET(zte_pon_shm, vlan_ids, 326);
SHM_OFFSET(zte_pon_shm, mcast_vids, 358);
SHM_OFFSET(zte_pon_shm, pond_rx_msgs, 392);
SHM_OFFSET(zte_pon_shm, pond_tx_msgs, 400);
SHM_OFFSET(zte_pon_shm, pond_parse_errs, 408);
SHM_OFFSET(zte_pon_shm, pond_version, 416);
SHM_OFFSET(zte_pon_shm, pond_protocol, 432);
SHM_OFFSET(zte_pon_shm, pond_state, 440);
SHM_OFFSET(zte_pon_shm, pond_auth_meaning, 464);
SHM_OFFSET(zte_pon_shm, pond_enh_mode, 488);
SHM_OFFSET(zte_pon_shm, olt_vendor_id, 500);
SHM_OFFSET(zte_pon_shm, olt_equip_id, 508);
SHM_OFFSET(zte_pon_shm, olt_version, 532);
SHM_OFFSET(zte_pon_shm, fac_has_loid_pw, 550);
SHM_OFFSET(zte_pon_shm, fac_has_regid, 551);
SHM_OFFSET(zte_pon_shm, pad_fac, 552);
SHM_OFFSET(zte_pon_shm, fac_param_part, 554);
SHM_OFFSET(zte_pon_shm, fac_model, 570);
SHM_OFFSET(zte_pon_shm, fac_hw_ver, 618);
SHM_OFFSET(zte_pon_shm, fac_sn, 638);
SHM_OFFSET(zte_pon_shm, fac_vendor_id, 658);
SHM_OFFSET(zte_pon_shm, fac_vssn, 666);
SHM_OFFSET(zte_pon_shm, fac_mac, 682);
SHM_OFFSET(zte_pon_shm, fac_loid, 702);
SHM_OFFSET(zte_pon_shm, opt_valid_ddm, 730);
SHM_OFFSET(zte_pon_shm, opt_calib_busy, 731);
SHM_OFFSET(zte_pon_shm, opt_ring_head, 732);
SHM_OFFSET(zte_pon_shm, opt_ring_count, 734);
SHM_OFFSET(zte_pon_shm, pad_opt, 736);
SHM_OFFSET(zte_pon_shm, opt_calib_bytes, 740);
SHM_OFFSET(zte_pon_shm, opt_temp_x100, 744);
SHM_OFFSET(zte_pon_shm, opt_vcc_mv, 748);
SHM_OFFSET(zte_pon_shm, opt_bias_ua10, 752);
SHM_OFFSET(zte_pon_shm, opt_tx_dbm_x100, 756);
SHM_OFFSET(zte_pon_shm, opt_rx_dbm_x100, 760);
SHM_OFFSET(zte_pon_shm, rx_dbm_ring, 764);
SHM_OFFSET(zte_pon_shm, tx_dbm_ring, 884);
SHM_OFFSET(zte_pon_shm, opt_i2c_bus, 1004);
SHM_OFFSET(zte_pon_shm, opt_chip, 1016);
SHM_OFFSET(zte_pon_shm, opt_calib_part, 1032);
SHM_OFFSET(zte_pon_shm, opt_calib_status, 1048);
SHM_OFFSET(zte_pon_shm, opt_a2_status, 1072);
SHM_OFFSET(zte_pon_shm, fttr_present, 1088);
SHM_OFFSET(zte_pon_shm, fttr_zx201_ready, 1089);
SHM_OFFSET(zte_pon_shm, fttr_pon_abs, 1090);
SHM_OFFSET(zte_pon_shm, fttr_bob_rst_n, 1091);
SHM_OFFSET(zte_pon_shm, fttr_tx_disable, 1092);
SHM_OFFSET(zte_pon_shm, fttr_ctrl_en, 1093);
SHM_OFFSET(zte_pon_shm, fttr_bosa_present, 1094);
SHM_OFFSET(zte_pon_shm, fttr_bosa_calibrated, 1095);
SHM_OFFSET(zte_pon_shm, fttr_bosa_valid_ddm, 1096);
SHM_OFFSET(zte_pon_shm, fttr_bosa_bus, 1097);
SHM_OFFSET(zte_pon_shm, fttr_bosa_addr, 1098);
SHM_OFFSET(zte_pon_shm, fttr_zx201_chip_id, 1100);
SHM_OFFSET(zte_pon_shm, fttr_die_temp_raw, 1104);
SHM_OFFSET(zte_pon_shm, fttr_onu_online, 1108);
SHM_OFFSET(zte_pon_shm, fttr_onu_total, 1112);
SHM_OFFSET(zte_pon_shm, fttr_temp_x100, 1116);
SHM_OFFSET(zte_pon_shm, fttr_vcc_mv, 1120);
SHM_OFFSET(zte_pon_shm, fttr_bias_ua10, 1124);
SHM_OFFSET(zte_pon_shm, fttr_tx_dbm_x100, 1128);
SHM_OFFSET(zte_pon_shm, fttr_rx_dbm_x100, 1132);
SHM_OFFSET(zte_pon_shm, fttr_raw_ddm, 1136);
SHM_OFFSET(zte_pon_shm, fttr_flags, 1146);
SHM_OFFSET(zte_pon_shm, fttr_mode, 1148);
SHM_OFFSET(zte_pon_shm, fttr_phase, 1172);
SHM_OFFSET(zte_pon_shm, fttr_bosa_chip, 1196);
SHM_OFFSET(zte_pon_shm, fttr_calib_part, 1212);
SHM_OFFSET(zte_pon_shm, npu_flow_offload, 1236);
SHM_OFFSET(zte_pon_shm, npu_flow_offload_hw, 1237);
SHM_OFFSET(zte_pon_shm, npu_fullcone, 1238);
SHM_OFFSET(zte_pon_shm, npu_fullcone_active, 1239);
SHM_OFFSET(zte_pon_shm, npu_ready, 1240);
SHM_OFFSET(zte_pon_shm, npu_qos_enabled, 1241);
SHM_OFFSET(zte_pon_shm, npu_l2br_armed, 1242);
SHM_OFFSET(zte_pon_shm, npu_zx201_ready, 1243);
SHM_OFFSET(zte_pon_shm, npu_zx201_10g_link, 1244);
SHM_OFFSET(zte_pon_shm, npu_zx201_phy_link, 1245);
SHM_OFFSET(zte_pon_shm, npu_api, 1246);
SHM_OFFSET(zte_pon_shm, npu_seddr_mb, 1248);
SHM_OFFSET(zte_pon_shm, npu_ddr_mb, 1252);
SHM_OFFSET(zte_pon_shm, npu_zcam_used, 1256);
SHM_OFFSET(zte_pon_shm, npu_conntrack_total, 1260);
SHM_OFFSET(zte_pon_shm, npu_conntrack_offload, 1264);
SHM_OFFSET(zte_pon_shm, npu_tcp_cc, 1268);
SHM_OFFSET(zte_pon_shm, npu_wan_ports, 1284);
SHM_OFFSET(zte_pon_shm, npu_zx201_id, 1316);
SHM_OFFSET(zte_pon_shm, sys_cpu_cur_khz, 1332);
SHM_OFFSET(zte_pon_shm, sys_cpu_max_khz, 1336);
SHM_OFFSET(zte_pon_shm, sys_temp_cpu_x10, 1340);
SHM_OFFSET(zte_pon_shm, sys_temp_wifi24_x10, 1344);
SHM_OFFSET(zte_pon_shm, sys_temp_wifi5_x10, 1348);
SHM_OFFSET(zte_pon_shm, sys_mem_total_kb, 1352);
SHM_OFFSET(zte_pon_shm, sys_mem_used_kb, 1356);
SHM_OFFSET(zte_pon_shm, sys_mem_avail_kb, 1360);
SHM_OFFSET(zte_pon_shm, sys_zram_total_kb, 1364);
SHM_OFFSET(zte_pon_shm, sys_zram_used_kb, 1368);
SHM_OFFSET(zte_pon_shm, sys_uptime_sec, 1372);
SHM_OFFSET(zte_pon_shm, sys_cpu_gov, 1376);
SHM_OFFSET(zte_pon_shm, sys_load1, 1396);
SHM_OFFSET(zte_pon_shm, port_count, 1408);
SHM_OFFSET(zte_pon_shm, vlan_count, 1409);
SHM_OFFSET(zte_pon_shm, flow_count, 1410);
SHM_OFFSET(zte_pon_shm, l2br_supported, 1411);
SHM_OFFSET(zte_pon_shm, l2br_ppu_armed, 1412);
SHM_OFFSET(zte_pon_shm, l2br_slot_count, 1413);
SHM_OFFSET(zte_pon_shm, l2br_fdb_hw, 1414);
SHM_OFFSET(zte_pon_shm, l2br_fdb_used, 1416);
SHM_OFFSET(zte_pon_shm, npu_zx201_flags, 1418);
SHM_OFFSET(zte_pon_shm, l2br_pon_rx_pkts, 1420);
SHM_OFFSET(zte_pon_shm, l2br_pon_tx_pkts, 1424);
SHM_OFFSET(zte_pon_shm, ports, 1432);
SHM_OFFSET(zte_pon_shm, vlans, 1960);
SHM_OFFSET(zte_pon_shm, flows, 2536);
SHM_OFFSET(zte_pon_shm, l2br_slots, 2728);
#undef SHM_OFFSET

static inline void zte_pon_shm_write_begin(volatile struct zte_pon_shm *shm)
{
	uint32_t s = __atomic_load_n(&shm->seq, __ATOMIC_RELAXED);

	__atomic_store_n(&shm->seq, (s + 1U) | 1U, __ATOMIC_RELEASE);
	__atomic_thread_fence(__ATOMIC_ACQ_REL);
}

static inline void zte_pon_shm_write_end(volatile struct zte_pon_shm *shm)
{
	uint32_t s = __atomic_load_n(&shm->seq, __ATOMIC_RELAXED);

	__atomic_thread_fence(__ATOMIC_RELEASE);
	__atomic_store_n(&shm->seq, (s + 1U) & ~1U, __ATOMIC_RELEASE);
}

static inline bool zte_pon_shm_read_snapshot(const volatile struct zte_pon_shm *shm,
					     struct zte_pon_shm *out)
{
	int tries;

	if (!shm || !out)
		return false;

	for (tries = 0; tries < 12; tries++) {
		uint32_t s1 = __atomic_load_n(&shm->seq, __ATOMIC_ACQUIRE);
		uint32_t s2;

		if (s1 & 1U)
			continue;
		/* Snapshot fields after seq; preserve atomic viewer heartbeat exclusion */
		memcpy(out, (const void *)shm, sizeof(*out));
		__atomic_thread_fence(__ATOMIC_ACQUIRE);
		s2 = __atomic_load_n(&shm->seq, __ATOMIC_ACQUIRE);
		if (s1 == s2 &&
		    out->magic == ZTE_PON_SHM_MAGIC &&
		    out->version == ZTE_PON_SHM_VERSION) {
			out->seq = s1;
			return true;
		}
	}
	return false;
}

#endif /* ZTE_PON_SHM_H */
