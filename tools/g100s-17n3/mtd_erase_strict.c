#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <mtd/mtd-user.h>

int main(int argc, char **argv) {
	if (argc != 4) {
		fprintf(stderr, "usage: %s <mtd_dev> <hex_offset> <hex_len>\n", argv[0]);
		return 2;
	}
	const char *dev = argv[1];
	char *e1 = NULL, *e2 = NULL;
	unsigned long long off = strtoull(argv[2], &e1, 0);
	unsigned long long len = strtoull(argv[3], &e2, 0);
	if (!e1 || *e1 || !e2 || *e2 || len == 0) {
		fprintf(stderr, "invalid offset/len\n");
		return 2;
	}
	int is_mtd1 = (strcmp(dev, "/dev/mtd1") == 0);
	int fd = open(dev, O_RDWR);
	if (fd < 0) {
		perror("open");
		return 1;
	}
	struct mtd_info_user info;
	if (ioctl(fd, MEMGETINFO, &info) != 0) {
		perror("MEMGETINFO");
		close(fd);
		return 1;
	}
	/*
	 * Hard safety lock: NEVER erase the stock bootloader region on mtd1
	 * below 0x300000.
	 *  - G100S-17N3 (512 MiB, 256 KiB PEB): env lives at mtd1 +0x300000,
	 *    so nothing below 0x300000 may ever be erased.
	 *  - G100P-17N3 (256 MiB, 128 KiB PEB): stock mtd1 "u-boot" is exactly
	 *    3 MiB and its single 128 KiB env sits at +0x280000. Only that one
	 *    PEB (off=0x280000 len=0x20000) is allowed.
	 */
	if (is_mtd1 && off < 0x300000ULL) {
		int g100p_env = (info.size == 0x300000U && info.erasesize == 0x20000U &&
				 off == 0x280000ULL && len == 0x20000ULL);
		if (!g100p_env) {
			fprintf(stderr, "REFUSED: /dev/mtd1 offset 0x%llx len 0x%llx < 0x300000 (u-boot code!)\n",
				off, len);
			close(fd);
			return 3;
		}
	}
	if (info.erasesize == 0 || (off % info.erasesize) != 0 || (len % info.erasesize) != 0) {
		fprintf(stderr, "unaligned off=0x%llx len=0x%llx erasesize=0x%x\n", off, len, info.erasesize);
		close(fd);
		return 2;
	}
	if (off + len > info.size) {
		fprintf(stderr, "out of range: off+len=0x%llx > mtd.size=0x%x\n", off + len, info.size);
		close(fd);
		return 2;
	}
	unsigned long long erased = 0, skipped = 0;
	for (unsigned long long cur = off; cur < off + len; cur += info.erasesize) {
		loff_t pos = (loff_t)cur;
		int bad = ioctl(fd, MEMGETBADBLOCK, &pos);
		if (bad < 0) {
			perror("MEMGETBADBLOCK");
			close(fd);
			return 1;
		}
		if (bad > 0) {
			fprintf(stderr, "skip bad block at 0x%llx\n", cur);
			skipped++;
			continue;
		}
		struct erase_info_user ei;
		ei.start = (uint32_t)cur;
		ei.length = info.erasesize;
		if (ioctl(fd, MEMERASE, &ei) != 0) {
			fprintf(stderr, "MEMERASE failed at 0x%llx: %s\n", cur, strerror(errno));
			close(fd);
			return 1;
		}
		erased++;
	}
	close(fd);
	printf("OK: dev=%s off=0x%llx len=0x%llx erased=%llu skipped_bad=%llu\n",
	       dev, off, len, erased, skipped);
	return 0;
}
