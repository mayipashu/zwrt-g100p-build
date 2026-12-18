/* SPDX-License-Identifier: GPL-2.0-only */
/* rpcd runs these synchronous readers on its event loop: read bounded, local
 * snapshots only. No CLI dispatch, history traversal or device ioctl here. */
static void rpc_emit_zram(void)
{
	struct zram_stats z;
	char line[512];
	bool ok = rpc_read_line("/sys/block/zram0/mm_stat", line, sizeof(line)) &&
		  zram_parse(line, &z);

	if (!ok) {
		rpc_add_null(&g_rbuf, "zram_original_bytes");
		rpc_add_null(&g_rbuf, "zram_compressed_bytes");
		rpc_add_null(&g_rbuf, "zram_physical_bytes");
		rpc_add_null(&g_rbuf, "zram_peak_bytes");
		rpc_add_null(&g_rbuf, "zram_saved_bytes");
		return;
	}
	blobmsg_add_u64(&g_rbuf, "zram_original_bytes", z.original);
	blobmsg_add_u64(&g_rbuf, "zram_compressed_bytes", z.compressed);
	blobmsg_add_u64(&g_rbuf, "zram_physical_bytes", z.physical);
	blobmsg_add_u64(&g_rbuf, "zram_peak_bytes", z.peak);
	blobmsg_add_u64(&g_rbuf, "zram_saved_bytes",
			z.original > z.physical ? z.original - z.physical : 0);
}

static struct json_object *rpc_local_json(const char *path)
{
	struct json_tokener *tok;
	struct json_object *obj;
	ssize_t n = rpc_read_file_raw(path, g_home_scratch, sizeof(g_home_scratch));

	if (n <= 0 || n > 16384 || memchr(g_home_scratch, 0, (size_t)n))
		return NULL;
	tok = json_tokener_new_ex(12);
	if (!tok)
		return NULL;
	json_tokener_set_flags(tok, JSON_TOKENER_STRICT);
	obj = json_tokener_parse_ex(tok, g_home_scratch, (int)n);
	bool ok = json_tokener_get_error(tok) == json_tokener_success &&
		  json_object_is_type(obj, json_type_object);
	json_tokener_free(tok);
	if (!ok) {
		if (obj)
			json_object_put(obj);
		return NULL;
	}
	return obj;
}

static struct json_object *rpc_member(struct json_object *obj, const char *key)
{
	struct json_object *value = NULL;

	if (obj && json_object_is_type(obj, json_type_object))
		json_object_object_get_ex(obj, key, &value);
	return value;
}

static struct json_object *rpc_load_stats(uint64_t now_ms)
{
	struct json_object *stats = rpc_local_json("/var/run/zte-home-stats.json");
	struct json_object *stamp = rpc_member(stats, "sample_mono_ms");
	struct json_object *schema = rpc_member(stats, "schema");

	if (!stats)
		return NULL;
	if (json_object_is_type(schema, json_type_int) && json_object_get_int64(schema) == 1 &&
	    json_object_is_type(stamp, json_type_int) && json_object_get_int64(stamp) > 0 &&
	    now_ms - (uint64_t)json_object_get_int64(stamp) <= 15000ULL)
		return stats;
	json_object_put(stats);
	return NULL;
}

static void rpc_emit_apps(struct json_object *stats)
{
	struct json_object *apps = rpc_member(stats, "apps");
	struct json_object *rows = rpc_member(apps, "apps");

	if (json_object_is_type(rows, json_type_array) && json_object_array_length(rows) <= 14)
		blobmsg_add_json_element(&g_rbuf, "apps", apps);
	else
		rpc_add_null(&g_rbuf, "apps");
}

static bool rpc_count(struct json_object *obj, const char *key, uint32_t *out)
{
	struct json_object *v = rpc_member(obj, key);
	int64_t n;

	if (!json_object_is_type(v, json_type_int))
		return false;
	n = json_object_get_int64(v);
	if (n < 0 || n > UINT32_MAX)
		return false;
	*out = (uint32_t)n;
	return true;
}

static void rpc_emit_conntrack(struct json_object *stats)
{
	struct json_object *ct = rpc_member(stats, "conntrack");
	struct json_object *complete = rpc_member(ct, "complete");
	uint32_t total, hw, sw, normal;
	bool ok = json_object_is_type(complete, json_type_boolean) &&
		  json_object_get_boolean(complete) && rpc_count(ct, "total", &total) &&
		  rpc_count(ct, "hw", &hw) && rpc_count(ct, "sw", &sw) &&
		  rpc_count(ct, "normal", &normal) && (uint64_t)hw + sw + normal == total;

	if (ok) {
		blobmsg_add_u32(&g_rbuf, "conntrack_total", total);
		blobmsg_add_u32(&g_rbuf, "conntrack_hw", hw);
		blobmsg_add_u32(&g_rbuf, "conntrack_sw", sw);
		blobmsg_add_u32(&g_rbuf, "conntrack_normal", normal);
	} else {
		rpc_add_null(&g_rbuf, "conntrack_total");
		rpc_add_null(&g_rbuf, "conntrack_hw");
		rpc_add_null(&g_rbuf, "conntrack_sw");
		rpc_add_null(&g_rbuf, "conntrack_normal");
	}
	if (ok && total)
		blobmsg_add_double(&g_rbuf, "hw_flow_pct", 100.0 * hw / total);
	else
		rpc_add_null(&g_rbuf, "hw_flow_pct");
}

static void rpc_copy_value(struct json_object *obj, const char *key)
{
	struct json_object *value = rpc_member(obj, key);

	if (value)
		blobmsg_add_json_element(&g_rbuf, key, value);
}

static void rpc_public_cache(const char *name, struct json_object *obj, const char *const *keys)
{
	void *t = blobmsg_open_table(&g_rbuf, name);

	for (; *keys; ++keys)
		rpc_copy_value(obj, *keys);
	blobmsg_close_table(&g_rbuf, t);
}

static void rpc_emit_update_summary(void)
{
	static const char *const state_fields[] = {
		"phase", "transaction_id", "version", "bytes_done", "bytes_total",
		"percent", "speed_bps", "eta_sec", "keep_config", "ready_to_flash",
		"sysupgrade_tested", "error", "message", "updated_at", NULL
	};
	static const char *const check_fields[] = {
		"checked_at", "channel", "current_version", "latest_version", "update_available",
		"notes", "min_version", "filename", "size", "sha256", "board_supported",
		"compat_matched", "min_version_ok", "error", "ram_guard", NULL
	};
	char boot[64] = "", version[48] = "", build[64] = "";
	struct json_object *state = rpc_local_json("/var/run/zte-ota/state.json");
	struct json_object *check = rpc_local_json("/var/run/zte-ota/check.json");
	void *t = blobmsg_open_table(&g_rbuf, "update_summary");

	rpc_read_line("/proc/sys/kernel/random/boot_id", boot, sizeof(boot));
	rpc_read_line("/rom/etc/zwrt_version", version, sizeof(version));
	rpc_read_line("/rom/etc/zwrt_build", build, sizeof(build));
	blobmsg_add_u8(&g_rbuf, "available", boot[0] && version[0] && build[0]);
	blobmsg_add_string(&g_rbuf, "boot_id", boot);
	blobmsg_add_string(&g_rbuf, "current_version", version);
	blobmsg_add_string(&g_rbuf, "build_id", build);
	rpc_copy_value(state, "phase");
	rpc_copy_value(state, "transaction_id");
	rpc_copy_value(check, "latest_version");
	rpc_copy_value(check, "update_available");
	rpc_public_cache("state", state, state_fields);
	rpc_public_cache("check", check, check_fields);
	blobmsg_close_table(&g_rbuf, t);
	if (state)
		json_object_put(state);
	if (check)
		json_object_put(check);
}

static bool rpc_read_stats_rtt(struct json_object *stats, double *out_rtt_ms)
{
	struct json_object *v = rpc_member(stats, "rtt_ms");
	double rtt;

	if (!v)
		return false;
	if (json_object_is_type(v, json_type_double))
		rtt = json_object_get_double(v);
	else if (json_object_is_type(v, json_type_int))
		rtt = (double)json_object_get_int64(v);
	else
		return false;
	if (!(rtt > 0.0 && rtt < 60000.0))
		return false;
	*out_rtt_ms = (double)((uint64_t)(rtt * 10.0 + 0.5)) / 10.0;
	return true;
}
