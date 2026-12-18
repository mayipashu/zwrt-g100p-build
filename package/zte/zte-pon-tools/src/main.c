/* SPDX-License-Identifier: GPL-2.0-only */
#include "zte_pond.h"
#include "zte_pon_shm.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop_flag = 0;
static volatile sig_atomic_t g_reload_flag = 0;

static void on_signal(int sig)
{
	if (sig == SIGHUP)
		g_reload_flag = 1;
	else
		g_stop_flag = 1;
}

static uint64_t epoch_now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
		return zte_mono_ms();
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static const char *normalize_event_kind(const char *type)
{
	if (!type)
		return "lifecycle";
	if (!strcmp(type, "me332") || !strcmp(type, "security"))
		return "security";
	if (!strcmp(type, "auth") || !strcmp(type, "authentication"))
		return "authentication";
	if (!strcmp(type, "init") || !strcmp(type, "state") ||
	    !strcmp(type, "datapath") || !strcmp(type, "reload"))
		return "lifecycle";
	return type;
}

static void zte_pond_log_event_v(struct zte_pond_ctx *ctx, int prio,
				 const char *type, const char *fmt, va_list ap)
{
	struct zte_pond_event *ev;

	(void)prio;
	if (!ctx || !type || !fmt)
		return;
	ctx->event_seq++;
	if (ctx->event_seq == 0U)
		ctx->event_seq = 1U;
	ev = &ctx->events[(ctx->event_seq - 1U) % ZTE_MAX_EVENTS];
	ev->seq = ctx->event_seq;
	ev->ts_ms = epoch_now_ms();
	snprintf(ev->type, sizeof(ev->type), "%s", normalize_event_kind(type));

	vsnprintf(ev->detail, sizeof(ev->detail), fmt, ap);

	fprintf(stderr, "zte-pond: [%s] %s\n", ev->type, ev->detail);
}

void zte_pond_log_event(struct zte_pond_ctx *ctx, const char *type,
			const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	zte_pond_log_event_v(ctx, LOG_INFO, type, fmt, ap);
	va_end(ap);
}

void zte_pond_log_event_prio(struct zte_pond_ctx *ctx, int prio,
			     const char *type, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	zte_pond_log_event_v(ctx, prio, type, fmt, ap);
	va_end(ap);
}

static void load_local_mac(struct zte_pond_ctx *ctx)
{
	char path[128], line[64];
	FILE *fp;

	if (ctx->cfg.pon_mac_set) {
		memcpy(ctx->local_mac, ctx->cfg.pon_mac_bytes, 6U);
		return;
	}

	snprintf(path, sizeof(path), "/sys/class/net/%s/address", ctx->cfg.netdev);
	fp = fopen(path, "r");
	if (fp) {
		if (fgets(line, sizeof(line), fp) &&
		    zte_parse_mac_str(line, ctx->local_mac)) {
			fclose(fp);
			return;
		}
		fclose(fp);
	}
	if (ctx->fac.mac[0] && zte_parse_mac_str(ctx->fac.mac, ctx->local_mac))
		return;
	ctx->local_mac[0] = 0x02U;
	ctx->local_mac[1] = 0x27U;
	ctx->local_mac[2] = 0x91U;
	ctx->local_mac[3] = 0x33U;
	ctx->local_mac[4] = 0x00U;
	ctx->local_mac[5] = 0x01U;
}

static void log_cfg_warnings(struct zte_pond_ctx *ctx)
{
	if (ctx->cfg.enh_psk_invalid)
		zte_pond_log_event(ctx, "security",
				   "WARNING: invalid enh_sec_psk ignored (use 'sn_sn', 'zero', or 32-char hex); using sn_sn");
	if (ctx->cfg.pon_mac_invalid)
		zte_pond_log_event(ctx, "config",
				   "WARNING: invalid macaddr ignored (must be unicast XX:XX:XX:XX:XX:XX); using factory MAC");
}

static void ensure_parent_dir(const char *path)
{
	char tmp[256];
	char *p;
	size_t n;

	if (!path || !path[0])
		return;
	n = strlen(path);
	if (n >= sizeof(tmp))
		return;
	memcpy(tmp, path, n + 1U);
	p = strrchr(tmp, '/');
	if (!p || p == tmp)
		return;
	*p = '\0';
	for (p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			(void)mkdir(tmp, 0755);
			*p = '/';
		}
	}
	(void)mkdir(tmp, 0755);
}

static int open_ipc_server(const char *sock_path, dev_t *out_dev, ino_t *out_ino)
{
	struct sockaddr_un sun;
	struct stat st;
	int fd, fl;

	if (out_dev)
		*out_dev = 0;
	if (out_ino)
		*out_ino = 0;

	ensure_parent_dir(sock_path);
	unlink(sock_path);
	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		return -errno;

	fl = fcntl(fd, F_GETFL, 0);
	if (fl >= 0)
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	fcntl(fd, F_SETFD, FD_CLOEXEC);

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);

	if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
		int err = -errno;

		close(fd);
		return err;
	}
	chmod(sock_path, 0600);
	if (listen(fd, 8) < 0) {
		int err = -errno;

		close(fd);
		unlink(sock_path);
		return err;
	}
	if (stat(sock_path, &st) == 0) {
		if (out_dev)
			*out_dev = st.st_dev;
		if (out_ino)
			*out_ino = st.st_ino;
	}
	return fd;
}

static void ensure_ipc_server_alive(struct zte_pond_ctx *ctx,
				    const char *sock_path, uint64_t now_ms)
{
	struct stat st;
	bool need_rebind = false;

	if (now_ms < ctx->next_sock_check_ms)
		return;
	ctx->next_sock_check_ms = now_ms + 2000ULL;

	if (ctx->sock_fd < 0) {
		need_rebind = true;
	} else if (stat(sock_path, &st) != 0 ||
		   (ctx->sock_ino != 0 &&
		    (st.st_dev != ctx->sock_dev || st.st_ino != ctx->sock_ino))) {
		need_rebind = true;
	}
	if (!need_rebind)
		return;

	if (ctx->sock_fd >= 0) {
		close(ctx->sock_fd);
		ctx->sock_fd = -1;
	}
	ctx->sock_fd = open_ipc_server(sock_path, &ctx->sock_dev, &ctx->sock_ino);
	if (ctx->sock_fd >= 0)
		zte_pond_log_event(ctx, "init", "IPC socket %s ready", sock_path);
}

static void push_auth_state_to_kernel(struct zte_pond_ctx *ctx)
{
	uint32_t st;

	if (!ctx->auth_status_dirty || ctx->pon_fd < 0)
		return;
	ctx->auth_status_dirty = false;
	st = (ctx->auth_status >= 0) ? (uint32_t)ctx->auth_status : 0xffU;
	(void)ioctl(ctx->pon_fd, ZTE_PON_IOC_SET_AUTH_STATE, &st);
	zte_pond_shm_refresh(ctx, zte_mono_ms(), true);
}

static void push_datapath_to_kernel(struct zte_pond_ctx *ctx)
{
	struct zte_pon_datapath dp;

	if (ctx->pon_fd < 0)
		return;

	if (!zte_mode_is_epon(ctx->cfg.pon_mode))
		zte_omci_resolve_flows(ctx);

	memset(&dp, 0, sizeof(dp));
	if (ctx->channel_available) {
		dp.count = ctx->flow_count;
		dp.service_ready = ctx->service_ready ? 1U : 0U;
		if (dp.count > 0U)
			memcpy(dp.flows, ctx->flows, dp.count * sizeof(dp.flows[0]));
	}

	if (ioctl(ctx->pon_fd, ZTE_PON_IOC_SET_DATAPATH, &dp) == 0) {
		if (dp.service_ready)
			snprintf(ctx->backend_state, sizeof(ctx->backend_state), "ready");
		else if (ctx->channel_available)
			snprintf(ctx->backend_state, sizeof(ctx->backend_state),
				 zte_mode_is_epon(ctx->cfg.pon_mode) ? "oam_auth" : "provisioning");
		zte_pond_log_event(ctx, "datapath",
				   "Applied %u flow(s), service_ready=%u",
				   (unsigned int)dp.count,
				   (unsigned int)dp.service_ready);
	} else {
		zte_pond_log_event(ctx, "datapath",
				   "SET_DATAPATH failed (count=%u, ready=%u, errno=%d)",
				   (unsigned int)dp.count,
				   (unsigned int)dp.service_ready, errno);
		return;
	}
	ctx->datapath_dirty = false;
	zte_pond_shm_refresh(ctx, zte_mono_ms(), true);
}

static void write_sysfs_str(const char *dir, const char *attr, const char *val)
{
	char path[224];
	int fd;
	size_t len;

	if (!dir || !*dir || !attr || !val)
		return;
	if ((size_t)snprintf(path, sizeof(path), "%s/%s", dir, attr) >= sizeof(path))
		return;
	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return;
	len = strlen(val);
	if (write(fd, val, len) < 0) {
		/* Ignore best-effort LED sysfs write errors */
	}
	close(fd);
}

static void find_led_dir_suffix(const char *suffix, char *out, size_t out_sz)
{
	DIR *dir;
	struct dirent *ent;
	size_t suf_len;

	if (!out || out_sz == 0U)
		return;
	out[0] = '\0';
	if (!suffix || !*suffix)
		return;
	suf_len = strlen(suffix);

	dir = opendir("/sys/class/leds");
	if (!dir)
		return;
	while ((ent = readdir(dir)) != NULL) {
		size_t nlen = strlen(ent->d_name);

		if (ent->d_name[0] == '.' || nlen <= suf_len)
			continue;
		if (strcmp(ent->d_name + (nlen - suf_len), suffix) == 0) {
			if ((size_t)snprintf(out, out_sz, "/sys/class/leds/%s",
					     ent->d_name) < out_sz)
				break;
			out[0] = '\0';
		}
	}
	closedir(dir);
}

static void pon_leds_init(struct zte_pond_ctx *ctx)
{
	find_led_dir_suffix(":pon", ctx->led_pon_dir, sizeof(ctx->led_pon_dir));
	find_led_dir_suffix(":los", ctx->led_los_dir, sizeof(ctx->led_los_dir));
	ctx->led_pon_mode = -1;
	ctx->led_los_mode = -1;
}

static void pon_leds_apply(struct zte_pond_ctx *ctx, int8_t pon_mode,
			   int8_t los_mode)
{
	if (ctx->led_los_dir[0] && los_mode != ctx->led_los_mode) {
		write_sysfs_str(ctx->led_los_dir, "trigger", "none");
		write_sysfs_str(ctx->led_los_dir, "brightness",
				los_mode ? "1" : "0");
		ctx->led_los_mode = los_mode;
	}

	if (ctx->led_pon_dir[0] && pon_mode != ctx->led_pon_mode) {
		if (pon_mode == 1) {
			write_sysfs_str(ctx->led_pon_dir, "trigger", "timer");
			write_sysfs_str(ctx->led_pon_dir, "delay_on", "250");
			write_sysfs_str(ctx->led_pon_dir, "delay_off", "250");
		} else {
			write_sysfs_str(ctx->led_pon_dir, "trigger", "none");
			write_sysfs_str(ctx->led_pon_dir, "brightness",
					pon_mode == 2 ? "1" : "0");
		}
		ctx->led_pon_mode = pon_mode;
	}
}

static void try_open_oam_socket(struct zte_pond_ctx *ctx, uint64_t now_ms)
{
	if (!ctx->cfg.enabled || !zte_mode_is_epon(ctx->cfg.pon_mode) ||
	    ctx->oam_fd >= 0 || now_ms < ctx->next_oam_open_ms)
		return;
	if (zte_oam_open_socket(ctx) == 0)
		ctx->next_oam_open_ms = 0;
	else
		ctx->next_oam_open_ms = now_ms + 1000ULL;
}

static void maybe_reregister_epon_mac(struct zte_pond_ctx *ctx, uint64_t now_ms)
{
	struct zte_pon_info info;
	struct zte_pon_config rcfg;

	if (!ctx->cfg.enabled || ctx->pon_fd < 0 ||
	    !zte_mode_is_epon(ctx->cfg.pon_mode) ||
	    now_ms < ctx->next_epon_rereg_ms)
		return;
	memset(&info, 0, sizeof(info));
	if (ioctl(ctx->pon_fd, ZTE_PON_IOC_GET_INFO, &info) < 0)
		return;
	if (!zte_mode_is_epon(info.pon_mode) || !info.initialized ||
	    info.rx_los)
		return;
	if (info.onu_state >= 5U && info.state_seq != ctx->last_state_seq) {
		memcpy(ctx->epon_reg_mac, ctx->local_mac, 6U);
		ctx->epon_reg_mac_valid = true;
		return;
	}
	if (info.onu_state >= 5U && ctx->epon_reg_mac_valid &&
	    memcmp(ctx->epon_reg_mac, ctx->local_mac, 6U) == 0)
		return;

	memset(&rcfg, 0, sizeof(rcfg));
	rcfg.flags = ZTE_PON_CFG_F_REREGISTER;
	if (ioctl(ctx->pon_fd, ZTE_PON_IOC_SET_CONFIG, &rcfg) == 0) {
		memcpy(ctx->epon_reg_mac, ctx->local_mac, 6U);
		ctx->epon_reg_mac_valid = true;
		ctx->next_epon_rereg_ms = now_ms + 3000ULL;
		zte_pond_log_event_prio(
			ctx, LOG_NOTICE, "state",
			"EPON MAC changed to %02x:%02x:%02x:%02x:%02x:%02x (state=%u), triggered EMAC soft-reset re-registration",
			ctx->local_mac[0], ctx->local_mac[1], ctx->local_mac[2],
			ctx->local_mac[3], ctx->local_mac[4], ctx->local_mac[5],
			(unsigned int)info.onu_state);
	}
}

static void reset_on_pon_mode_change(struct zte_pond_ctx *ctx, uint32_t new_mode)
{
	bool now_epon = zte_mode_is_epon(new_mode);
	bool had_dp = ctx->service_ready || ctx->flow_count > 0U;

	if (!ctx->cfg.omcc_ver_explicit)
		ctx->cfg.omcc_ver = (new_mode == ZTE_PON_MODE_GPON) ?
				    0xa0U : 0xb0U;

	ctx->channel_available = false;
	ctx->service_ready = false;
	ctx->flow_count = 0;
	ctx->active_alloc_id = 0;
	ctx->active_gem_id = 0;
	ctx->auth_status = -1;
	ctx->auth_status_dirty = false;
	ctx->datapath_dirty = false;
	ctx->last_onu_state = 0;
	ctx->last_onu_id = 0;
	ctx->last_epon_cnt_valid = false;
	ctx->epon_o5_since_ms = 0;
	zte_oam_reset_state(ctx);
	if (had_dp && ctx->pon_fd >= 0) {
		struct zte_pon_datapath dp;

		memset(&dp, 0, sizeof(dp));
		(void)ioctl(ctx->pon_fd, ZTE_PON_IOC_SET_DATAPATH, &dp);
	}
	if (now_epon) {
		ctx->mib_count = 0;
		snprintf(ctx->backend_state, sizeof(ctx->backend_state), "waiting_link");
	} else {
		zte_oam_close_socket(ctx);
		ctx->next_oam_open_ms = 0;
		zte_omci_mib_reset(ctx);
		snprintf(ctx->backend_state, sizeof(ctx->backend_state), "waiting_o5");
	}
}

static void sync_kernel_state(struct zte_pond_ctx *ctx)
{
	struct zte_pon_info info;
	bool is_epon, state_changed = false;
	int8_t los_mode, pon_mode;

	if (ctx->pon_fd < 0)
		return;
	if (ioctl(ctx->pon_fd, ZTE_PON_IOC_GET_INFO, &info) < 0)
		return;

	if (ctx->last_state_seq != info.state_seq ||
	    ctx->last_onu_state != info.onu_state)
		state_changed = true;
	ctx->last_state_seq = info.state_seq;
	if (info.initialized && ctx->cfg.pon_mode != info.pon_mode) {
		ctx->cfg.pon_mode = info.pon_mode;
		snprintf(ctx->cfg.mode_str, sizeof(ctx->cfg.mode_str), "%s",
			 zte_mode_to_str(info.pon_mode));
		reset_on_pon_mode_change(ctx, info.pon_mode);
		zte_pond_log_event_prio(ctx, LOG_NOTICE, "state",
					"Synced live kernel PON mode -> %s",
					ctx->cfg.mode_str);
		state_changed = true;
	}
	is_epon = zte_mode_is_epon(info.pon_mode);

	if (is_epon) {
		bool mpcp_up = info.initialized && !info.rx_los &&
			       info.onu_state >= 5U;
		bool no_signal = info.rx_los || !info.ds_synced;

		if (mpcp_up) {
			pon_mode = 2;
			los_mode = 0;
		} else if (no_signal) {
			pon_mode = 0;
			los_mode = 1;
		} else {
			pon_mode = info.initialized ? 1 : 0;
			los_mode = 0;
		}
		pon_leds_apply(ctx, pon_mode, los_mode);

		if (mpcp_up) {
			struct zte_pon_epon_info ei;
			bool fast_rereg = false;
			uint32_t prev_ack = ctx->last_epon_reg_ack;
			uint32_t prev_dereg = ctx->last_epon_dereg_cnt;

			memset(&ei, 0, sizeof(ei));
			if (ioctl(ctx->pon_fd, ZTE_PON_IOC_GET_EPON_INFO, &ei) == 0) {
				if (ctx->last_onu_state >= 5U &&
				    ctx->last_epon_cnt_valid &&
				    (ei.mpcp_tx_reg_ack != ctx->last_epon_reg_ack ||
				     ei.mpcp_dereg_cnt != ctx->last_epon_dereg_cnt))
					fast_rereg = true;
				ctx->last_epon_reg_ack = ei.mpcp_tx_reg_ack;
				ctx->last_epon_dereg_cnt = ei.mpcp_dereg_cnt;
				ctx->last_epon_cnt_valid = true;
			}
			if (ctx->last_onu_state < 5U) {
				load_local_mac(ctx);
				memcpy(ctx->epon_reg_mac, ctx->local_mac, 6U);
				ctx->epon_reg_mac_valid = true;
				ctx->next_oam_open_ms = 0;
			}
			try_open_oam_socket(ctx, zte_mono_ms());
			if (ctx->last_onu_state < 5U) {
				ctx->service_ready = false;
				ctx->flow_count = 0;
				zte_oam_reset_state(ctx);
				ctx->epon_o5_since_ms = zte_mono_ms();
				ctx->auth_status = -1;
				ctx->auth_status_dirty = false;
				snprintf(ctx->backend_state,
					 sizeof(ctx->backend_state),
					 "oam_discovery");
				zte_pond_log_event_prio(
					ctx, LOG_NOTICE, "state",
					"EPON MPCP link up (llid_idx=%u), awaiting OAM discovery",
					(unsigned int)info.onu_id);
				state_changed = true;
			} else if (fast_rereg) {
				ctx->channel_available = false;
				ctx->service_ready = false;
				ctx->flow_count = 0;
				ctx->auth_status = -1;
				ctx->auth_status_dirty = false;
				zte_oam_reset_state(ctx);
				ctx->epon_o5_since_ms = zte_mono_ms();
				push_datapath_to_kernel(ctx);
				snprintf(ctx->backend_state,
					 sizeof(ctx->backend_state),
					 "oam_discovery");
				zte_pond_log_event_prio(
					ctx, LOG_NOTICE, "state",
					"EPON fast MPCP re-registration (reg_ack=%u->%u, dereg=%u->%u), resetting OAM",
					(unsigned int)prev_ack,
					(unsigned int)ctx->last_epon_reg_ack,
					(unsigned int)prev_dereg,
					(unsigned int)ctx->last_epon_dereg_cnt);
				state_changed = true;
			} else if (ctx->service_ready && !info.service_ready) {
				ctx->datapath_dirty = true;
				ctx->datapath_due_ms = zte_mono_ms();
				push_datapath_to_kernel(ctx);
				state_changed = true;
			} else if (!ctx->backend_state[0] ||
				   strcmp(ctx->backend_state, "starting") == 0 ||
				   strcmp(ctx->backend_state, "waiting_link") == 0) {
				snprintf(ctx->backend_state,
					 sizeof(ctx->backend_state),
					 "oam_discovery");
			}
		} else {
			ctx->epon_reg_mac_valid = false;
			ctx->last_epon_cnt_valid = false;
			ctx->epon_o5_since_ms = 0;
			if (ctx->channel_available || ctx->last_onu_state >= 5U ||
			    ctx->oam_remote_seen) {
				ctx->channel_available = false;
				ctx->service_ready = false;
				ctx->flow_count = 0;
				ctx->auth_status = -1;
				ctx->auth_status_dirty = false;
				zte_oam_reset_state(ctx);
				push_datapath_to_kernel(ctx);
				zte_pond_log_event_prio(ctx, LOG_WARNING, "state",
							"EPON MPCP link down");
				state_changed = true;
			}
			snprintf(ctx->backend_state, sizeof(ctx->backend_state),
				 "waiting_link");
		}
		ctx->last_onu_state = info.onu_state;
		ctx->last_onu_id = info.onu_id;
		if (state_changed)
			zte_pond_shm_refresh(ctx, zte_mono_ms(), true);
		return;
	}

	los_mode = info.rx_los ? 1 : 0;

	if (info.onu_state == 5U)
		pon_mode = 2;
	else if (!info.rx_los && info.onu_state >= 2U && info.onu_state <= 4U)
		pon_mode = 1;
	else
		pon_mode = 0;
	pon_leds_apply(ctx, pon_mode, los_mode);

	if (info.onu_state == 5U) {
		if (!ctx->channel_available || ctx->last_onu_id != info.onu_id) {
			ctx->channel_available = true;
			ctx->last_onu_state = 5U;
			ctx->last_onu_id = info.onu_id;
			ctx->auth_status = -1;
			ctx->auth_status_dirty = false;
			zte_omci_mib_reset(ctx);
			snprintf(ctx->backend_state, sizeof(ctx->backend_state), "provisioning");
			zte_pond_log_event(ctx, "state",
					   "Entered O5 Operation (ONU-ID=%u, EqD=%u)",
					   (unsigned int)info.onu_id,
					   (unsigned int)info.eqd);
			state_changed = true;
		}
	} else {
		if (ctx->channel_available || ctx->last_onu_state == 5U) {
			ctx->channel_available = false;
			ctx->service_ready = false;
			ctx->flow_count = 0;
			ctx->active_alloc_id = 0;
			ctx->active_gem_id = 0;
			ctx->auth_status = -1;
			ctx->auth_status_dirty = false;
			zte_omci_mib_reset(ctx);
			snprintf(ctx->backend_state, sizeof(ctx->backend_state), "waiting_o5");
			push_datapath_to_kernel(ctx);
			zte_pond_log_event(ctx, "state", "Left O5 -> state O%u",
					   (unsigned int)info.onu_state);
			state_changed = true;
		} else if (!ctx->backend_state[0]) {
			snprintf(ctx->backend_state, sizeof(ctx->backend_state), "waiting_o5");
		}
		ctx->last_onu_state = info.onu_state;
		ctx->last_onu_id = info.onu_id;
	}

	if (state_changed)
		zte_pond_shm_refresh(ctx, zte_mono_ms(), true);
}

static void drain_omci_channel(struct zte_pond_ctx *ctx)
{
	uint8_t rx_buf[ZTE_PON_OMCI_MAX_PDU + 16];
	uint8_t tx_buf[ZTE_PON_OMCI_MAX_PDU + 16];

	if (ctx->pon_fd < 0)
		return;

	for (;;) {
		ssize_t n = read(ctx->pon_fd, rx_buf, sizeof(rx_buf));
		size_t tx_len = 0;
		uint8_t rx_dev_id;

		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;

		/* EPON Slow Protocol 0x8809 OAMPDUs share /dev/zte-pon RX ring with OMCI. */
		if (zte_mode_is_epon(ctx->cfg.pon_mode)) {
			zte_oam_process_frame(ctx, rx_buf, (size_t)n);
			push_auth_state_to_kernel(ctx);
			continue;
		}

		if (!ctx->channel_available) {
			ctx->channel_available = true;
			ctx->last_onu_state = 5U;
			snprintf(ctx->backend_state, sizeof(ctx->backend_state), "provisioning");
		}

		rx_dev_id = (n >= 4 && rx_buf[3] == 0x0bU) ? 0x0bU : 0x0aU;
		if (zte_omci_handle_pdu(ctx, rx_buf, (size_t)n,
					tx_buf, sizeof(tx_buf), &tx_len) == 0 &&
		    tx_len > 0U) {
			if (ctx->esc_pending_msk_push) {
				struct zte_pon_msk msk_req;

				memset(&msk_req, 0, sizeof(msk_req));
				memcpy(msk_req.msk, ctx->esc_pending_msk, 16U);
				msk_req.ik_mode = ctx->cfg.omci_ik_mode;
				if (ioctl(ctx->pon_fd, ZTE_PON_IOC_SET_MSK, &msk_req) < 0)
					zte_pond_log_event(ctx, "omci",
							   "SET_MSK ioctl failed (errno=%d)",
							   errno);
				zte_secure_zero(&msk_req, sizeof(msk_req));
				zte_secure_zero(ctx->esc_pending_msk,
						sizeof(ctx->esc_pending_msk));
				ctx->esc_pending_msk_push = false;
			}

			if (write(ctx->pon_fd, tx_buf, tx_len) > 0)
				ctx->tx_messages++;

			while (ctx->test_res_count > 0U) {
				size_t tr_len = zte_omci_pop_test_result_pdu(ctx,
									     tx_buf,
									     sizeof(tx_buf));
				if (tr_len == 0U)
					break;
				if (write(ctx->pon_fd, tx_buf, tr_len) > 0)
					ctx->tx_messages++;
			}

			while (ctx->avc_count > 0U) {
				size_t avc_len = zte_omci_pop_avc_pdu(ctx, rx_dev_id,
								      tx_buf,
								      sizeof(tx_buf));
				if (avc_len == 0U)
					break;
				if (write(ctx->pon_fd, tx_buf, avc_len) > 0)
					ctx->tx_messages++;
			}
		}

		push_auth_state_to_kernel(ctx);
	}
}

static void reload_runtime_cfg(struct zte_pond_ctx *ctx, const char *pon_cfg_path)
{
	struct zte_uci_cfg new_cfg;
	uint8_t old_mode = ctx->cfg.pon_mode;
	char old_netdev[16];
	char old_loid[28];
	char old_loid_passwd[16];
	char old_oam_profile[16];
	char old_epon_auth_mode[16];
	uint8_t old_mac[6];
	bool auth_cfg_changed, mode_changed;

	snprintf(old_netdev, sizeof(old_netdev), "%s", ctx->cfg.netdev);
	snprintf(old_loid, sizeof(old_loid), "%s", ctx->cfg.loid);
	snprintf(old_loid_passwd, sizeof(old_loid_passwd), "%s", ctx->cfg.loid_passwd);
	snprintf(old_oam_profile, sizeof(old_oam_profile), "%s", ctx->cfg.oam_profile);
	snprintf(old_epon_auth_mode, sizeof(old_epon_auth_mode), "%s", ctx->cfg.epon_auth_mode);
	memcpy(old_mac, ctx->local_mac, 6U);

	(void)zte_load_factory_info(&ctx->fac, false);
	(void)zte_load_uci_cfg(pon_cfg_path, "/etc/config/zte-pon",
			       &ctx->fac, &new_cfg);
	ctx->cfg = new_cfg;
	load_local_mac(ctx);
	mode_changed = (old_mode != ctx->cfg.pon_mode);
	if (mode_changed)
		reset_on_pon_mode_change(ctx, ctx->cfg.pon_mode);

	auth_cfg_changed = strcmp(old_loid, ctx->cfg.loid) != 0 ||
			   strcmp(old_loid_passwd, ctx->cfg.loid_passwd) != 0 ||
			   strcmp(old_oam_profile, ctx->cfg.oam_profile) != 0 ||
			   strcmp(old_epon_auth_mode, ctx->cfg.epon_auth_mode) != 0;
	zte_secure_zero(old_loid_passwd, sizeof(old_loid_passwd));

	if (!ctx->cfg.enabled || !zte_mode_is_epon(ctx->cfg.pon_mode) ||
	    strcmp(old_netdev, ctx->cfg.netdev) != 0) {
		zte_oam_close_socket(ctx);
		ctx->next_oam_open_ms = 0;
	}
	if (ctx->cfg.enabled && zte_mode_is_epon(ctx->cfg.pon_mode)) {
		bool mac_changed = memcmp(old_mac, ctx->local_mac, 6U) != 0;

		if (mac_changed) {
			maybe_reregister_epon_mac(ctx, zte_mono_ms());
		} else if (auth_cfg_changed || ctx->auth_status >= 2) {
			struct zte_pon_config rcfg;

			ctx->auth_status = -1;
			ctx->auth_status_dirty = false;
			memset(&rcfg, 0, sizeof(rcfg));
			rcfg.flags = ZTE_PON_CFG_F_REREGISTER;
			if (ctx->pon_fd >= 0 &&
			    ioctl(ctx->pon_fd, ZTE_PON_IOC_SET_CONFIG, &rcfg) == 0) {
				ctx->next_epon_rereg_ms = zte_mono_ms() + 3000ULL;
				zte_pond_log_event_prio(
					ctx, LOG_NOTICE, "reload",
					"EPON auth config updated (auth_mode=%s, loid=%s), cancelled silence and triggered re-registration",
					ctx->cfg.epon_auth_mode,
					ctx->cfg.loid[0] ? "set" : "empty");
			}
		}
		if (ctx->oam_fd < 0) {
			ctx->next_oam_open_ms = 0;
			try_open_oam_socket(ctx, zte_mono_ms());
		}
	}

	if (!zte_mode_is_epon(ctx->cfg.pon_mode)) {
		if (!mode_changed) {
			if (!ctx->channel_available) {
				zte_omci_mib_reset(ctx);
			} else {
				zte_omci_refresh_identity(ctx);
				ctx->datapath_dirty = true;
			}
		}
	} else {
		ctx->mib_count = 0;
	}

	zte_pond_log_event(ctx, "reload",
			   "Reloaded config (mode=%s, sn=%s, mac=%02x:%02x:%02x:%02x:%02x:%02x, auth_mode=%s, loid=%s)",
			   ctx->cfg.mode_str,
			   ctx->cfg.sn[0] ? ctx->cfg.sn : "-",
			   ctx->local_mac[0], ctx->local_mac[1], ctx->local_mac[2],
			   ctx->local_mac[3], ctx->local_mac[4], ctx->local_mac[5],
			   ctx->cfg.epon_auth_mode,
			   ctx->cfg.loid[0] ? "set" : "empty");
	log_cfg_warnings(ctx);
	zte_pond_shm_refresh(ctx, zte_mono_ms(), true);
}

/* --- Non-blocking 8-slot IPC client pool (never stalls OMCI/OAM poll loop) --- */
#define ZTE_IPC_MAX_CLIENTS      8U
#define ZTE_IPC_READ_TIMEOUT_MS  2000ULL
#define ZTE_IPC_WRITE_TIMEOUT_MS 5000ULL

struct pond_ipc_client {
	int               fd;
	bool              writing;
	char              req[128];
	size_t            req_len;
	struct zte_strbuf resp;
	size_t            resp_off;
	uint64_t          deadline_ms;
};

static void ipc_client_close(struct pond_ipc_client *c)
{
	if (c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
	sb_free(&c->resp);
	c->writing = false;
	c->req_len = 0;
	c->resp_off = 0;
	c->deadline_ms = 0;
}

static void ipc_client_try_write(struct pond_ipc_client *c)
{
	if (c->fd < 0 || !c->writing)
		return;
	if (c->resp.oom || !c->resp.buf) {
		ipc_client_close(c);
		return;
	}
	while (c->resp_off < c->resp.len) {
		ssize_t w = send(c->fd, c->resp.buf + c->resp_off,
				 c->resp.len - c->resp_off, MSG_NOSIGNAL);

		if (w > 0) {
			c->resp_off += (size_t)w;
			continue;
		}
		if (w < 0 && errno == EINTR)
			continue;
		if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return;
		ipc_client_close(c);
		return;
	}
	ipc_client_close(c);
}

static void ipc_client_dispatch(struct zte_pond_ctx *ctx,
				const char *pon_cfg_path,
				struct pond_ipc_client *c)
{
	size_t n = c->req_len;

	c->req[n] = '\0';
	while (n > 0 && (c->req[n - 1] == '\n' || c->req[n - 1] == '\r' ||
			 c->req[n - 1] == ' '))
		c->req[--n] = '\0';

	sb_init(&c->resp, 1024);
	if (!strcasecmp(c->req, "STATUS")) {
		zte_pond_format_status_json(ctx, &c->resp);
	} else if (!strcasecmp(c->req, "DATAPATH")) {
		zte_pond_format_datapath_json(ctx, &c->resp);
	} else if (!strncasecmp(c->req, "EVENTS", 6)) {
		uint32_t after = 0;

		if (c->req[6] == ' ')
			after = (uint32_t)strtoul(c->req + 7, NULL, 10);
		zte_pond_format_events_json(ctx, after, &c->resp);
	} else if (!strcasecmp(c->req, "RELOAD")) {
		reload_runtime_cfg(ctx, pon_cfg_path);
		sb_puts(&c->resp, "{\"ok\":true}");
	} else {
		sb_puts(&c->resp, "{\"error\":\"unknown_command\"}");
	}

	sb_puts(&c->resp, "\n");
	c->writing = true;
	c->resp_off = 0;
	c->deadline_ms = zte_mono_ms() + ZTE_IPC_WRITE_TIMEOUT_MS;
	ipc_client_try_write(c);
}

static void ipc_client_try_read(struct zte_pond_ctx *ctx,
				const char *pon_cfg_path,
				struct pond_ipc_client *c)
{
	while (c->fd >= 0 && !c->writing) {
		size_t avail = sizeof(c->req) - 1U - c->req_len;
		ssize_t n;

		if (avail == 0U) {
			ipc_client_dispatch(ctx, pon_cfg_path, c);
			return;
		}
		n = read(c->fd, c->req + c->req_len, avail);
		if (n > 0) {
			c->req_len += (size_t)n;
			if (memchr(c->req, '\n', c->req_len) != NULL ||
			    c->req_len >= sizeof(c->req) - 1U) {
				ipc_client_dispatch(ctx, pon_cfg_path, c);
				return;
			}
			continue;
		}
		if (n == 0) {
			if (c->req_len > 0U)
				ipc_client_dispatch(ctx, pon_cfg_path, c);
			else
				ipc_client_close(c);
			return;
		}
		if (errno == EINTR)
			continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			return;
		ipc_client_close(c);
		return;
	}
}

static void handle_ipc_accept(struct zte_pond_ctx *ctx,
			      const char *pon_cfg_path,
			      struct pond_ipc_client *clients,
			      size_t max_clients)
{
	if (ctx->sock_fd < 0)
		return;

	for (;;) {
		int cfd = accept(ctx->sock_fd, NULL, NULL);
		int fl;
		size_t slot = max_clients;

		if (cfd < 0) {
			if (errno == EINTR)
				continue;
			return;
		}
		fl = fcntl(cfd, F_GETFL, 0);
		if (fl < 0 ||
		    fcntl(cfd, F_SETFL, fl | O_NONBLOCK) < 0 ||
		    fcntl(cfd, F_SETFD, FD_CLOEXEC) < 0) {
			close(cfd);
			continue;
		}
		for (size_t k = 0; k < max_clients; k++) {
			if (clients[k].fd < 0) {
				slot = k;
				break;
			}
		}
		if (slot == max_clients) {
			close(cfd);
			continue;
		}
		memset(&clients[slot], 0, sizeof(clients[slot]));
		clients[slot].fd = cfd;
		clients[slot].deadline_ms = zte_mono_ms() + ZTE_IPC_READ_TIMEOUT_MS;
		ipc_client_try_read(ctx, pon_cfg_path, &clients[slot]);
	}
}

/* --- Built-in zte-pondctl UNIX socket client --- */
static int run_pondctl_client(int argc, char **argv)
{
	const char *sock_path = ZTE_PON_SOCK_PATH;
	const char *cmd = "status";
	uint32_t after_seq = 0;
	struct sockaddr_un sun;
	char req[64], buf[4096];
	int fd, i;
	ssize_t n;

	for (i = 1; i < argc; i++) {
		if ((!strcmp(argv[i], "--sock") || !strcmp(argv[i], "-s")) && i + 1 < argc) {
			sock_path = argv[++i];
		} else if ((!strcmp(argv[i], "--line") || !strcmp(argv[i], "-l")) && i + 1 < argc) {
			i++;
		} else if (!strcmp(argv[i], "--after") && i + 1 < argc) {
			after_seq = (uint32_t)strtoul(argv[++i], NULL, 10);
		} else if (!strcmp(argv[i], "--ctl")) {
			continue;
		} else if (argv[i][0] != '-') {
			cmd = argv[i];
		}
	}

	if (!strcasecmp(cmd, "status"))
		snprintf(req, sizeof(req), "STATUS\n");
	else if (!strcasecmp(cmd, "datapath"))
		snprintf(req, sizeof(req), "DATAPATH\n");
	else if (!strcasecmp(cmd, "events"))
		snprintf(req, sizeof(req), "EVENTS %u\n", (unsigned int)after_seq);
	else if (!strcasecmp(cmd, "reload"))
		snprintf(req, sizeof(req), "RELOAD\n");
	else {
		fprintf(stderr, "Usage: zte-pondctl <status|datapath|events|reload> [--after N]\n");
		return 1;
	}

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		return 1;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
		close(fd);
		return 1;
	}

	if (write(fd, req, strlen(req)) < 0) {
		close(fd);
		return 1;
	}
	while ((n = read(fd, buf, sizeof(buf))) > 0) {
		if (fwrite(buf, 1, (size_t)n, stdout) != (size_t)n)
			break;
	}
	fflush(stdout);
	close(fd);
	return 0;
}

#ifdef ZTE_CORE_MULTICALL
int zte_pond_main(int argc, char **argv)
#else
int main(int argc, char **argv)
#endif
{
	const char *prog = strrchr(argv[0], '/');
	const char *pon_cfg_path = "/etc/config/pon";
	const char *dev_path = ZTE_PON_DEV_PATH;
	const char *sock_path = ZTE_PON_SOCK_PATH;
	struct zte_pond_ctx *ctx;
	struct pond_ipc_client ipc_clients[ZTE_IPC_MAX_CLIENTS];
	struct sigaction sa;
	int i;

	g_stop_flag = 0;
	g_reload_flag = 0;
	prog = prog ? prog + 1 : argv[0];
	if (strstr(prog, "pondctl") != NULL ||
	    (argc > 1 && strcmp(argv[1], "--ctl") == 0))
		return run_pondctl_client(argc, argv);

	for (i = 1; i < argc; i++) {
		if ((!strcmp(argv[i], "-c") || !strcmp(argv[i], "--config")) && i + 1 < argc)
			pon_cfg_path = argv[++i];
		else if ((!strcmp(argv[i], "-d") || !strcmp(argv[i], "--dev")) && i + 1 < argc)
			dev_path = argv[++i];
		else if ((!strcmp(argv[i], "-s") || !strcmp(argv[i], "--sock")) && i + 1 < argc)
			sock_path = argv[++i];
		else if (!strcmp(argv[i], "-v") || !strcmp(argv[i], "--version")) {
			printf("zte-pond %s\n", ZTE_POND_VERSION);
			return 0;
		}
	}

	ctx = calloc(1, sizeof(*ctx));
	if (!ctx)
		return 1;
	ctx->pon_fd = -1;
	ctx->sock_fd = -1;
	ctx->oam_fd = -1;
	ctx->auth_status = -1;

	memset(ipc_clients, 0, sizeof(ipc_clients));
	for (size_t ci = 0; ci < ZTE_IPC_MAX_CLIENTS; ci++)
		ipc_clients[ci].fd = -1;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	(void)zte_load_factory_info(&ctx->fac, false);
	(void)zte_load_uci_cfg(pon_cfg_path, "/etc/config/zte-pon",
			       &ctx->fac, &ctx->cfg);
	load_local_mac(ctx);
	pon_leds_init(ctx);
	zte_omci_mib_reset(ctx);
	zte_oam_reset_state(ctx);
	ctx->subif_vlan_hash = zte_pon_scan_subif_hash(ctx->cfg.netdev);
	snprintf(ctx->backend_state, sizeof(ctx->backend_state),
		 ctx->cfg.enabled ? "starting" : "disabled");

	ctx->sock_fd = open_ipc_server(sock_path, &ctx->sock_dev, &ctx->sock_ino);
	if (ctx->sock_fd < 0)
		fprintf(stderr, "zte-pond: warning: IPC socket %s failed (%d)\n",
			sock_path, ctx->sock_fd);
	ctx->next_sock_check_ms = zte_mono_ms() + 2000ULL;

	if (zte_pond_shm_init(ctx) < 0)
		fprintf(stderr, "zte-pond: warning: shm %s unavailable\n", ZTE_PON_SHM_PATH);

	zte_pond_log_event(ctx, "init", "zte-pond v%s started (mode=%s, dev=%s, shm=%s)",
			   ZTE_POND_VERSION, ctx->cfg.mode_str, dev_path, ZTE_PON_SHM_PATH);
	log_cfg_warnings(ctx);

	while (!g_stop_flag) {
		struct pollfd pfds[4 + ZTE_IPC_MAX_CLIENTS];
		nfds_t nfds = 0;
		int pon_slot = -1, sock_slot = -1, oam_slot = -1, nl_slot = -1;
		int ipc_slots[ZTE_IPC_MAX_CLIENTS];
		int timeout_ms = 1000;
		uint64_t now_ms, shm_due_ms;

		for (size_t ci = 0; ci < ZTE_IPC_MAX_CLIENTS; ci++)
			ipc_slots[ci] = -1;

		if (g_reload_flag) {
			g_reload_flag = 0;
			reload_runtime_cfg(ctx, pon_cfg_path);
		}

		if (ctx->cfg.enabled && ctx->pon_fd < 0) {
			ctx->pon_fd = open(dev_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
			if (ctx->pon_fd >= 0) {
				sync_kernel_state(ctx);
				drain_omci_channel(ctx);
				zte_pond_shm_refresh(ctx, zte_mono_ms(), true);
			}
		} else if (!ctx->cfg.enabled &&
			   (ctx->pon_fd >= 0 || ctx->oam_fd >= 0)) {
			if (ctx->pon_fd >= 0) {
				close(ctx->pon_fd);
				ctx->pon_fd = -1;
			}
			zte_oam_close_socket(ctx);
			ctx->next_oam_open_ms = 0;
			ctx->channel_available = false;
			ctx->service_ready = false;
			pon_leds_apply(ctx, 0, 0);
			snprintf(ctx->backend_state, sizeof(ctx->backend_state), "disabled");
			zte_pond_shm_refresh(ctx, zte_mono_ms(), true);
		}

		now_ms = zte_mono_ms();
		if (ctx->cfg.enabled && zte_mode_is_epon(ctx->cfg.pon_mode))
			try_open_oam_socket(ctx, now_ms);
		else if (ctx->oam_fd >= 0)
			zte_oam_close_socket(ctx);
		ensure_ipc_server_alive(ctx, sock_path, now_ms);
		if (ctx->pon_fd >= 0 && now_ms >= ctx->next_led_poll_ms) {
			ctx->next_led_poll_ms = now_ms + 1000ULL;
			sync_kernel_state(ctx);
		}
		if (ctx->datapath_dirty) {
			if (now_ms >= ctx->datapath_due_ms) {
				push_datapath_to_kernel(ctx);
			} else {
				int rem = (int)(ctx->datapath_due_ms - now_ms);

				if (rem < timeout_ms)
					timeout_ms = rem;
			}
		}

		if (ctx->channel_available && !zte_mode_is_epon(ctx->cfg.pon_mode) &&
		    now_ms >= ctx->next_subif_poll_ms) {
			uint32_t nh = zte_pon_scan_subif_hash(ctx->cfg.netdev);

			ctx->next_subif_poll_ms = now_ms + 1000ULL;
			if (nh != ctx->subif_vlan_hash) {
				ctx->subif_vlan_hash = nh;
				ctx->datapath_dirty = true;
				ctx->datapath_due_ms = now_ms + 50ULL;
			}
		}

		shm_due_ms = zte_pond_shm_next_due_ms(now_ms);
		if (now_ms >= shm_due_ms) {
			zte_pond_shm_refresh(ctx, now_ms, false);
			shm_due_ms = zte_pond_shm_next_due_ms(now_ms);
		}
		if (shm_due_ms > now_ms) {
			uint64_t diff = shm_due_ms - now_ms;
			if (diff < (uint64_t)timeout_ms)
				timeout_ms = (int)(diff < 1ULL ? 1ULL : diff);
		}

		if (ctx->pon_fd >= 0) {
			pon_slot = (int)nfds;
			pfds[nfds].fd = ctx->pon_fd;
			pfds[nfds].events = POLLIN | POLLPRI;
			pfds[nfds].revents = 0;
			nfds++;
		}
		if (ctx->sock_fd >= 0) {
			sock_slot = (int)nfds;
			pfds[nfds].fd = ctx->sock_fd;
			pfds[nfds].events = POLLIN;
			pfds[nfds].revents = 0;
			nfds++;
		}
		if (ctx->oam_fd >= 0) {
			oam_slot = (int)nfds;
			pfds[nfds].fd = ctx->oam_fd;
			pfds[nfds].events = POLLIN;
			pfds[nfds].revents = 0;
			nfds++;
		}
		if (zte_pond_shm_netlink_fd() >= 0) {
			nl_slot = (int)nfds;
			pfds[nfds].fd = zte_pond_shm_netlink_fd();
			pfds[nfds].events = POLLIN;
			pfds[nfds].revents = 0;
			nfds++;
		}
		for (size_t ci = 0; ci < ZTE_IPC_MAX_CLIENTS; ci++) {
			uint64_t rem64;
			int rem;

			if (ipc_clients[ci].fd < 0)
				continue;
			if (now_ms >= ipc_clients[ci].deadline_ms) {
				ipc_client_close(&ipc_clients[ci]);
				continue;
			}
			ipc_slots[ci] = (int)nfds;
			pfds[nfds].fd = ipc_clients[ci].fd;
			pfds[nfds].events = ipc_clients[ci].writing ? POLLOUT : POLLIN;
			pfds[nfds].revents = 0;
			nfds++;

			rem64 = ipc_clients[ci].deadline_ms - now_ms;
			rem = rem64 > (uint64_t)timeout_ms ? timeout_ms : (int)rem64;
			if (rem < 1)
				rem = 1;
			if (rem < timeout_ms)
				timeout_ms = rem;
		}

		if (poll(pfds, nfds, timeout_ms) < 0) {
			if (errno == EINTR)
				continue;
			usleep(100000);
			continue;
		}

		if (pon_slot >= 0) {
			short rev = pfds[pon_slot].revents;

			if (rev & (POLLHUP | POLLERR | POLLNVAL)) {
				close(ctx->pon_fd);
				ctx->pon_fd = -1;
				ctx->channel_available = false;
			} else {
				if (rev & POLLPRI)
					sync_kernel_state(ctx);
				if (rev & POLLIN)
					drain_omci_channel(ctx);
			}
		}

		if (oam_slot >= 0) {
			short rev = pfds[oam_slot].revents;
			int rx_rc = 0;

			if (rev & POLLIN) {
				rx_rc = zte_oam_handle_rx(ctx);
				push_auth_state_to_kernel(ctx);
			}
			if ((rev & (POLLERR | POLLHUP | POLLNVAL)) || rx_rc < 0) {
				zte_oam_close_socket(ctx);
				ctx->next_oam_open_ms = zte_mono_ms() + 1000ULL;
			}
		}

		if (nl_slot >= 0 && (pfds[nl_slot].revents & POLLIN))
			zte_pond_shm_drain_netlink(ctx, zte_mono_ms());

		if (sock_slot >= 0) {
			short rev = pfds[sock_slot].revents;

			if (rev & POLLIN)
				handle_ipc_accept(ctx, pon_cfg_path, ipc_clients,
						  ZTE_IPC_MAX_CLIENTS);
			if (rev & (POLLERR | POLLHUP | POLLNVAL)) {
				if (ctx->sock_fd >= 0) {
					close(ctx->sock_fd);
					ctx->sock_fd = -1;
				}
			}
		}

		for (size_t ci = 0; ci < ZTE_IPC_MAX_CLIENTS; ci++) {
			short rev;

			if (ipc_slots[ci] < 0 || ipc_clients[ci].fd < 0)
				continue;
			rev = pfds[ipc_slots[ci]].revents;
			if (!rev)
				continue;
			if (rev & (POLLERR | POLLNVAL)) {
				ipc_client_close(&ipc_clients[ci]);
				continue;
			}
			if (ipc_clients[ci].writing) {
				if (rev & POLLHUP) {
					ipc_client_close(&ipc_clients[ci]);
					continue;
				}
				if (rev & POLLOUT)
					ipc_client_try_write(&ipc_clients[ci]);
			} else if (rev & (POLLIN | POLLHUP)) {
				ipc_client_try_read(ctx, pon_cfg_path, &ipc_clients[ci]);
			}
		}

		if (zte_mode_is_epon(ctx->cfg.pon_mode))
			zte_oam_periodic(ctx, zte_mono_ms());
	}

	for (size_t ci = 0; ci < ZTE_IPC_MAX_CLIENTS; ci++)
		ipc_client_close(&ipc_clients[ci]);

	pon_leds_apply(ctx, 0, 0);
	zte_oam_close_socket(ctx);
	zte_pond_shm_cleanup();
	if (ctx->sock_fd >= 0) {
		struct stat st;

		close(ctx->sock_fd);
		if (stat(sock_path, &st) == 0 &&
		    (ctx->sock_ino == 0 ||
		     (st.st_dev == ctx->sock_dev && st.st_ino == ctx->sock_ino)))
			unlink(sock_path);
	}
	if (ctx->pon_fd >= 0)
		close(ctx->pon_fd);

	zte_secure_zero(&ctx->cfg, sizeof(ctx->cfg));
	zte_secure_zero(&ctx->fac, sizeof(ctx->fac));
	zte_secure_zero(ctx->esc_pending_msk, sizeof(ctx->esc_pending_msk));
	zte_secure_zero(ctx->oam_churning_key, sizeof(ctx->oam_churning_key));
	free(ctx);
	return 0;
}
