// SPDX-License-Identifier: GPL-2.0-only
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "zte_core.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct str_set {
	char items[32][32];
	size_t count;
};

static void set_add(struct str_set *s, const char *val)
{
	if (!val || !*val || strlen(val) >= sizeof(s->items[0]))
		return;
	for (size_t i = 0; i < s->count; i++) {
		if (strcmp(s->items[i], val) == 0)
			return;
	}
	if (s->count < sizeof(s->items) / sizeof(s->items[0])) {
		snprintf(s->items[s->count], sizeof(s->items[0]), "%s", val);
		s->count++;
	}
}

static void set_add_words(struct str_set *s, const char *words)
{
	if (!words || !*words)
		return;
	char buf[256];
	char *save = NULL;

	snprintf(buf, sizeof(buf), "%s", words);
	for (char *tok = strtok_r(buf, " \t,\r\n", &save);
	     tok != NULL;
	     tok = strtok_r(NULL, " \t,\r\n", &save)) {
		set_add(s, tok);
	}
}

static bool path_exists_rel(const char *abs_path)
{
	char rel[384];
	struct stat sb;

	return stat(zc_rel_path(abs_path, rel, sizeof(rel)), &sb) == 0;
}

static bool read_driver_basename(const char *ifname, char *out, size_t out_sz)
{
	char pbuf[256], rel[384], lbuf[256];
	ssize_t n;

	out[0] = '\0';
	snprintf(pbuf, sizeof(pbuf), "/sys/class/net/%s/device/driver", ifname);
	n = readlink(zc_rel_path(pbuf, rel, sizeof(rel)), lbuf, sizeof(lbuf) - 1);
	if (n <= 0)
		return false;
	lbuf[n] = '\0';
	const char *base = strrchr(lbuf, '/');
	snprintf(out, out_sz, "%.*s", (int)(out_sz ? out_sz - 1U : 0U),
		 base ? (base + 1) : lbuf);
	return true;
}

static bool detect_dsa_topology(void)
{
	char rel[384];
	DIR *dir = opendir(zc_rel_path("/sys/class/net", rel, sizeof(rel)));
	struct dirent *de;
	bool is_dsa = false;

	if (!dir)
		return false;
	while ((de = readdir(dir)) != NULL) {
		char p1[320], p2[320];

		if (de->d_name[0] == '.')
			continue;
		snprintf(p1, sizeof(p1), "/sys/class/net/%s/dsa", de->d_name);
		snprintf(p2, sizeof(p2), "/sys/class/net/%s/phys_switch_id", de->d_name);
		if (path_exists_rel(p1) || path_exists_rel(p2)) {
			/* Exclude bare eth master itself which has dsa_ptr */
			char drv[64];
			if (!read_driver_basename(de->d_name, drv, sizeof(drv)) ||
			    strcmp(drv, "zx279133-eth") != 0) {
				is_dsa = true;
				break;
			}
		}
	}
	closedir(dir);
	return is_dsa;
}

static void strip_vlan_or_link(const char *in, char *out, size_t out_sz)
{
	snprintf(out, out_sz, "%s", in);
	char *at = strchr(out, '@');
	if (at)
		*at = '\0';
	char *dot = strchr(out, '.');
	if (dot)
		*dot = '\0';
}

/* LAN1 and its XMAC transport have the same platform driver. Only the
 * DT-labelled transport owns the internal link, including its VLANs. */
bool zc_is_companion_internal_port(const char *ifname)
{
	static const char label_path[] = "/proc/device-tree/soc/ethernet@19000000/label";
	char base[32], rel[384], label[32] = "eth0";
	FILE *fp;

	if (!ifname || !*ifname ||
	    !path_exists_rel("/proc/device-tree/soc/ethernet@19000000/zte,companion-lan"))
		return false;
	strip_vlan_or_link(ifname, base, sizeof(base));
	if (!strcmp(base, "mini-olt") || !strcmp(base, "fttr0"))
		return true;
	fp = fopen(zc_rel_path(label_path, rel, sizeof(rel)), "rb");
	if (fp) {
		size_t n = fread(label, 1, sizeof(label) - 1, fp);

		fclose(fp);
		label[n] = '\0';
		label[strcspn(label, "\r\n")] = '\0';
	}
	return !strcmp(base, label[0] ? label : "eth0");
}

static bool is_eligible_wan_port(const char *ifname, bool is_dsa)
{
	char net_p[256], br_p[256], brport_p[256], dsa_p[256], drv[64];

	if (!ifname || !*ifname || strcmp(ifname, "lo") == 0 ||
	    zc_is_companion_internal_port(ifname))
		return false;
	snprintf(net_p, sizeof(net_p), "/sys/class/net/%s", ifname);
	if (!path_exists_rel(net_p))
		return false;
	snprintf(br_p, sizeof(br_p), "/sys/class/net/%s/bridge", ifname);
	if (path_exists_rel(br_p))
		return false;
	snprintf(brport_p, sizeof(brport_p), "/sys/class/net/%s/brport", ifname);
	if (path_exists_rel(brport_p))
		return false;

	/* DSA CPU conduit exposes /sys/class/net/<dev>/dsa and/or zx279133-lan-conduit */
	snprintf(dsa_p, sizeof(dsa_p), "/sys/class/net/%s/dsa", ifname);
	(void)read_driver_basename(ifname, drv, sizeof(drv));
	if (strcmp(drv, "zx279133-lan-conduit") == 0 || path_exists_rel(dsa_p))
		return false;

	if (strcmp(drv, "zx279133-pon") == 0 ||
	    strcmp(drv, "zx279133-eth") == 0 ||
	    strcmp(drv, "zx279133-sg351-ge") == 0)
		return true;

	if (is_dsa && strchr(ifname, '.') == NULL) {
		char sw_p[256];
		snprintf(sw_p, sizeof(sw_p), "/sys/class/net/%s/phys_switch_id", ifname);
		if (path_exists_rel(sw_p))
			return true;
		/* Fallback: DSA user port whose lower_* points to DSA conduit */
		char rel[384];
		DIR *d = opendir(zc_rel_path(net_p, rel, sizeof(rel)));
		if (!d)
			return false;
		struct dirent *e;
		bool has_conduit_lower = false;
		while ((e = readdir(d)) != NULL) {
			if (strncmp(e->d_name, "lower_", 6) == 0) {
				char mdrv[64];
				if (read_driver_basename(e->d_name + 6, mdrv, sizeof(mdrv)) &&
				    strcmp(mdrv, "zx279133-lan-conduit") == 0) {
					has_conduit_lower = true;
					break;
				}
			}
		}
		closedir(d);
		return has_conduit_lower;
	}

	return false;
}

static bool is_pon_port_name(const char *ifname)
{
	char drv[64];

	if (!ifname || !*ifname)
		return false;
	if (read_driver_basename(ifname, drv, sizeof(drv)) &&
	    strcmp(drv, "zx279133-pon") == 0)
		return true;
	return strcmp(ifname, "pon") == 0 &&
	       (path_exists_rel("/proc/device-tree/soc/pon@17000000") ||
		path_exists_rel("/proc/device-tree/soc/ethernet@19000000/pon") ||
		path_exists_rel("/proc/device-tree/soc/pon"));
}

static void resolve_phys_ports_recursive(const char *dev, bool is_dsa,
					 bool via_bridge, int depth,
					 struct str_set *out)
{
	char base[32], net_p[256], br_p[256], brport_p[256], rel[384];
	bool is_br, is_brport;

	if (!dev || !*dev || depth > 6)
		return;

	snprintf(br_p, sizeof(br_p), "/sys/class/net/%s/bridge", dev);
	snprintf(brport_p, sizeof(brport_p), "/sys/class/net/%s/brport", dev);
	is_br = path_exists_rel(br_p);
	is_brport = path_exists_rel(brport_p);

	if (via_bridge || is_brport) {
		/*
		 * Never promote Ethernet bridge slaves (or bridged Ethernet
		 * VLANs such as lan1.10 in br-lan) to WAN. Only bridged
		 * `pon` / `pon.<vid>` (including `vlan_filtering=1` single
		 * bridge `br-lan.<vid>` and Mode 3B L3-on-bridge) resolves
		 * to the optical `pon` port.
		 */
		strip_vlan_or_link(dev, base, sizeof(base));
		if (is_pon_port_name(base)) {
			set_add(out, base);
			return;
		}
		if (!is_br)
			return;
	}

	if (!via_bridge && !is_br && !is_brport) {
		if (is_eligible_wan_port(dev, is_dsa)) {
			set_add(out, dev);
			return;
		}
		strip_vlan_or_link(dev, base, sizeof(base));
		if (!is_dsa && is_pon_port_name(base)) {
			set_add(out, base);
			return;
		}
		if (strcmp(base, dev) != 0 && is_eligible_wan_port(base, is_dsa)) {
			set_add(out, base);
			return;
		}
	}

	/* Walk /sys/class/net/<dev>/lower_* symlinks (PPPoE, VLAN, bridge, etc.) */
	snprintf(net_p, sizeof(net_p), "/sys/class/net/%s", dev);
	DIR *dir = opendir(zc_rel_path(net_p, rel, sizeof(rel)));
	if (dir) {
		struct dirent *de;
		while ((de = readdir(dir)) != NULL) {
			if (strncmp(de->d_name, "lower_", 6) == 0 && de->d_name[6])
				resolve_phys_ports_recursive(
					de->d_name + 6, is_dsa,
					via_bridge || is_br, depth + 1, out);
		}
		closedir(dir);
	}

	if (!via_bridge && !is_br && !is_brport) {
		strip_vlan_or_link(dev, base, sizeof(base));
		if (strcmp(base, dev) != 0)
			resolve_phys_ports_recursive(base, is_dsa, false,
						     depth + 1, out);
	}
}

static void extract_json_string_field(const char *json, const char *key,
				      struct str_set *out)
{
	char pat[64];
	const char *p;

	if (!json || !*json)
		return;
	snprintf(pat, sizeof(pat), "\"%s\"", key);
	p = strstr(json, pat);
	if (!p)
		return;
	p += strlen(pat);
	while (*p && (isspace((unsigned char)*p) || *p == ':'))
		p++;
	if (*p != '"')
		return;
	p++;
	char val[32];
	size_t w = 0;
	while (*p && *p != '"' && w + 1 < sizeof(val))
		val[w++] = *p++;
	val[w] = '\0';
	if (w > 0)
		set_add(out, val);
}

static void collect_uci_network_devs(const struct zc_uci_doc *net_doc,
				     const char *net_name,
				     struct str_set *cand_devs)
{
	const struct zc_uci_sec *ifc = zc_uci_find_named(net_doc, "interface", net_name);
	size_t start_cnt = cand_devs->count;

	if (ifc) {
		const char *proto = zc_uci_get(ifc, "proto", "");

		if (zc_uci_get_bool(ifc, "disabled", false) ||
		    !zc_uci_get_bool(ifc, "auto", true) ||
		    strcmp(proto, "none") == 0)
			return;
		for (const struct zc_uci_opt *o = ifc->opts; o; o = o->next) {
			if (!strcmp(o->key, "device") || !strcmp(o->key, "ifname"))
				set_add_words(cand_devs, o->val);
		}
	}

	/* Follow named `config device` sections matching collected device names */
	size_t end_cnt = cand_devs->count;
	for (size_t i = start_cnt; i < end_cnt; i++) {
		const char *dname = cand_devs->items[i];
		char dbase[32];

		strip_vlan_or_link(dname, dbase, sizeof(dbase));
		for (const struct zc_uci_sec *s = net_doc->secs; s; s = s->next) {
			if (strcmp(s->type, "device") != 0)
				continue;
			const char *nm = zc_uci_get(s, "name", s->name);
			if (!nm || (strcmp(nm, dname) != 0 && strcmp(nm, dbase) != 0))
				continue;
			const char *dtype = zc_uci_get(s, "type", "");
			bool dev_is_br = strcmp(dtype, "bridge") == 0 ||
					 strncmp(nm, "br-", 3) == 0;
			for (const struct zc_uci_opt *o = s->opts; o; o = o->next) {
				if (!strcmp(o->key, "ifname"))
					set_add_words(cand_devs, o->val);
				else if (!strcmp(o->key, "ports") && !dev_is_br)
					set_add_words(cand_devs, o->val);
				else if (!strcmp(o->key, "ports") && dev_is_br && o->val) {
					char pbuf[256], *save = NULL;

					snprintf(pbuf, sizeof(pbuf), "%s", o->val);
					for (char *tok = strtok_r(pbuf, " \t,\r\n", &save);
					     tok != NULL;
					     tok = strtok_r(NULL, " \t,\r\n", &save)) {
						char tbase[32], *col;

						snprintf(tbase, sizeof(tbase), "%s", tok);
						col = strchr(tbase, ':');
						if (col)
							*col = '\0';
						strip_vlan_or_link(tbase, tbase, sizeof(tbase));
						if (is_pon_port_name(tbase))
							set_add(cand_devs, tbase);
					}
				}
			}
		}
	}

	/* Query live netifd ubus status if not running under mock root */
	if (!zc_root_prefix()[0] && access("/bin/ubus", X_OK) == 0) {
		char obj[64];
		struct zc_buf jb;

		snprintf(obj, sizeof(obj), "network.interface.%s", net_name);
		char *uargv[] = { "/bin/ubus", "call", obj, "status", NULL };
		zc_buf_init(&jb, 512);
		if (zc_exec_capture(uargv, &jb) == 0 && jb.data) {
			extract_json_string_field(jb.data, "device", cand_devs);
			extract_json_string_field(jb.data, "l3_device", cand_devs);
		}
		zc_buf_free(&jb);
	}
}

void zc_collect_wan_phys_ports(struct zte_npu_wan_ports_req *req_out)
{
	struct zc_uci_doc fw_doc, net_doc;
	struct str_set wan_nets = { .count = 0 };
	struct str_set cand_devs = { .count = 0 };
	struct str_set phys_ports = { .count = 0 };
	bool is_dsa = detect_dsa_topology();

	memset(req_out, 0, sizeof(*req_out));
	req_out->version = ZTE_NPU_CTL_VERSION;
	req_out->op = ZTE_NPU_WAN_OP_SYNC;

	if (zc_uci_load("/etc/config/firewall", &fw_doc) == 0) {
		for (const struct zc_uci_sec *s = fw_doc.secs; s; s = s->next) {
			if (strcmp(s->type, "zone") != 0)
				continue;
			const char *zname = zc_uci_get(s, "name", "");
			bool masq = zc_uci_get_bool(s, "masq", false);
			if (strcmp(zname, "wan") != 0 && !masq)
				continue;
			for (const struct zc_uci_opt *o = s->opts; o; o = o->next) {
				if (!strcmp(o->key, "network"))
					set_add_words(&wan_nets, o->val);
				else if (!strcmp(o->key, "device"))
					set_add_words(&cand_devs, o->val);
			}
		}
		zc_uci_free(&fw_doc);
	}

	if (wan_nets.count == 0) {
		set_add(&wan_nets, "wan");
		set_add(&wan_nets, "wan6");
	}

	if (zc_uci_load("/etc/config/network", &net_doc) == 0) {
		for (size_t i = 0; i < wan_nets.count; i++)
			collect_uci_network_devs(&net_doc, wan_nets.items[i], &cand_devs);
		zc_uci_free(&net_doc);
	}

	for (size_t i = 0; i < cand_devs.count; i++)
		resolve_phys_ports_recursive(cand_devs.items[i], is_dsa, false, 0, &phys_ports);

	/*
	 * Early-boot L3 PON ONU fallback: if an enabled UCI WAN exists
	 * (cand_devs.count > 0, e.g. pppoe-wan or upper dev not yet created
	 * in sysfs when sqm-npu starts) and no physical WAN resolved yet,
	 * fall back to `pon` when `pon` exists and is not enslaved to a bridge.
	 */
	if (phys_ports.count == 0 && cand_devs.count > 0 && !is_dsa &&
	    is_pon_port_name("pon") &&
	    path_exists_rel("/sys/class/net/pon") &&
	    !path_exists_rel("/sys/class/net/pon/brport"))
		set_add(&phys_ports, "pon");

	/*
	 * Keep `pon` first when both PON and an Ethernet secondary WAN are
	 * configured simultaneously so `pon` remains Primary WAN (USCH/PPPoE)
	 * and `sqm-npu` selects `pon` as the default primary upload shaper.
	 */
	for (size_t pass = 0; pass < 2; pass++) {
		for (size_t i = 0; i < phys_ports.count &&
		     req_out->count < ZTE_NPU_WAN_MAX_PORTS; i++) {
			bool is_pon = strcmp(phys_ports.items[i], "pon") == 0;

			if ((pass == 0) != is_pon)
				continue;
			snprintf(req_out->ifnames[req_out->count],
				 sizeof(req_out->ifnames[0]),
				 "%.15s", phys_ports.items[i]);
			req_out->count++;
		}
	}
}

int zx279133_wan_ports_main(int argc, char **argv)
{
	struct zte_npu_wan_ports_req req;
	int rc;

	if (argc >= 2 && strcmp(argv[1], "--status") == 0) {
		zc_collect_wan_phys_ports(&req);
		req.version = ZTE_NPU_CTL_VERSION;
		req.op = ZTE_NPU_WAN_OP_GET;
		rc = zc_npu_ctl_call(ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS, &req, false);
		if (rc < 0) {
			fprintf(stderr, "zx279133-wan-ports: status failed: %s\n",
				strerror(-rc));
			return 1;
		}
		printf("configured=");
		for (uint32_t i = 0; i < req.count && i < ZTE_NPU_WAN_MAX_PORTS; i++)
			printf("%s%s", i ? "," : "", req.ifnames[i]);
		printf("\nactive=");
		for (uint32_t i = 0; i < req.active_count && i < ZTE_NPU_WAN_MAX_PORTS; i++)
			printf("%s%s", i ? "," : "", req.active_ifnames[i]);
		printf("\nhas_pon=%u\n", (unsigned int)req.has_pon_port);
		return 0;
	}

	zc_collect_wan_phys_ports(&req);
	rc = zc_npu_ctl_call(ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS, &req, true);
	if (rc < 0) {
		/* Tolerate early boot when kmod-zte-fnoffload is not yet loaded */
		return 0;
	}
	return 0;
}
