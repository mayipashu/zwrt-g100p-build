/* SPDX-License-Identifier: GPL-2.0-only */
static void rpc_unescape_mount_path(const char *src, char *dst, size_t dst_sz)
{
	size_t di = 0U;

	if (!dst || dst_sz == 0U)
		return;
	for (size_t si = 0U; src[si] != '\0' && di + 1U < dst_sz; si++) {
		if (src[si] == '\\' &&
		    src[si + 1U] >= '0' && src[si + 1U] <= '3' &&
		    src[si + 2U] >= '0' && src[si + 2U] <= '7' &&
		    src[si + 3U] >= '0' && src[si + 3U] <= '7') {
			unsigned int ch = (unsigned int)(src[si + 1U] - '0') * 64U +
					  (unsigned int)(src[si + 2U] - '0') * 8U +
					  (unsigned int)(src[si + 3U] - '0');
			dst[di++] = (char)ch;
			si += 3U;
		} else {
			dst[di++] = src[si];
		}
	}
	dst[di] = '\0';
}

static void rpc_read_usb_mount(struct rpc_usb_info *usb)
{
	char *p;
	int best_prio = -1;

	memset(usb, 0, sizeof(*usb));
	if (rpc_read_file_raw("/proc/mounts", g_home_scratch, sizeof(g_home_scratch)) <= 0)
		return;

	p = g_home_scratch;
	while (*p != '\0') {
		char *eol = strchr(p, '\n');
		char *line = p;
		char src[64], mp_raw[192];

		if (eol) {
			*eol = '\0';
			p = eol + 1;
		} else {
			p += strlen(p);
		}
		if (sscanf(line, "%63s %191s", src, mp_raw) != 2)
			continue;
		if (strncmp(src, "/dev/sd", 7) != 0 &&
		    strncmp(src, "/dev/nvme", 9) != 0)
			continue;
		{
			char mp[128];
			int prio = 0;

			rpc_unescape_mount_path(mp_raw, mp, sizeof(mp));
			if (strncmp(mp, "/mnt/", 5) == 0)
				prio = 2;
			else if (strcmp(mp, "/") != 0 && strcmp(mp, "/overlay") != 0)
				prio = 1;
			if (prio > best_prio) {
				best_prio = prio;
				usb->mounted = true;
				rpc_copy_str(usb->device, sizeof(usb->device), src + 5);
				rpc_copy_str(usb->mountpoint, sizeof(usb->mountpoint), mp);
			}
		}
	}
}
