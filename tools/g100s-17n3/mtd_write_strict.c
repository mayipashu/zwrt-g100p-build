// SPDX-License-Identifier: GPL-2.0-only
/*
 * mtd_write_strict: erase + write + per-block readback verify of a file into
 * a raw NAND MTD region, for stock ZTE firmware whose BusyBox/mtd-utils lack
 * nandwrite/flash_erase (G100P-17N3 stock `mtd_debug` only supports info/read).
 *
 *   mtd_write_strict <mtd_dev> <hex_offset> <hex_limit_len> <file>
 *   mtd_write_strict --scan|--dump <mtd_dev> (read-only G100P-17N6 transit)
 *
 *  - <hex_offset> must be erase-block aligned.
 *  - Data is written block by block starting at <offset>; bad blocks are
 *    skipped (same semantics as U-Boot `nand read` / `nandwrite -p`), the
 *    last block is padded with 0xFF. Writing never goes past
 *    <offset> + <limit_len>.
 *  - Every written block is read back and memcmp()-verified.
 *  - Same mtd1 bootloader lock as mtd_erase_strict: below 0x300000 only the
 *    G100P-17N3 env PEB (mtd1 size 0x300000, PEB 0x20000, off 0x280000,
 *    limit 0x20000) is writable, and a bad block there aborts.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <mtd/mtd-user.h>

static int all_ff(const unsigned char *p, size_t n)
{
	for (size_t i = 0; i < n; i++)
		if (p[i] != 0xff)
			return 0;
	return 1;
}

/* One bit per physical eraseblock, or an ECC-corrected main-area image with
 * FF holes at those same positions. Never infer bad blocks from erased bytes.
 * Keep this path separate from the legacy writer, including its open flags. */
static int n6_read(const char *dev, int dump)
{
	struct mtd_info_user info;
	int fd = open(dev, O_RDONLY);
	if (fd < 0 || ioctl(fd, MEMGETINFO, &info) != 0 ||
	    (info.type != MTD_NANDFLASH && info.type != MTD_MLCNANDFLASH) ||
	    info.erasesize != 0x40000 || info.writesize != 0x1000 ||
	    !info.size || info.size > 0x20000000 || info.size % info.erasesize)
		return 1;

	unsigned char *buf = dump ? malloc(info.erasesize) : NULL;
	if (dump && !buf)
		return 1;
	for (uint32_t off = 0; off < info.size; off += info.erasesize) {
		loff_t pos = off;
		int bad = ioctl(fd, MEMGETBADBLOCK, &pos);
		if (bad < 0)
			return 1;
		if (!dump) {
			if (putchar(bad ? '1' : '0') == EOF)
				return 1;
			continue;
		}
		if (bad)
			memset(buf, 0xff, info.erasesize);
		else if (pread(fd, buf, info.erasesize, off) != (ssize_t)info.erasesize)
			return 1;
		if (fwrite(buf, 1, info.erasesize, stdout) != info.erasesize)
			return 1;
	}
	free(buf);
	close(fd);
	return fflush(stdout) == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
	if (argc == 3 && (!strcmp(argv[1], "--scan") || !strcmp(argv[1], "--dump")))
		return n6_read(argv[2], !strcmp(argv[1], "--dump"));
	if (argc != 5) {
		fprintf(stderr, "usage: %s <mtd_dev> <hex_offset> <hex_limit_len> <file>\n", argv[0]);
		return 2;
	}
	const char *dev = argv[1];
	const char *path = argv[4];
	char *e1 = NULL, *e2 = NULL;
	unsigned long long off = strtoull(argv[2], &e1, 0);
	unsigned long long lim = strtoull(argv[3], &e2, 0);
	if (!e1 || *e1 || !e2 || *e2 || lim == 0) {
		fprintf(stderr, "invalid offset/limit\n");
		return 2;
	}

	int in = open(path, O_RDONLY);
	if (in < 0) {
		perror("open input");
		return 1;
	}
	struct stat st;
	if (fstat(in, &st) != 0 || st.st_size <= 0) {
		fprintf(stderr, "input empty or unreadable\n");
		return 2;
	}
	unsigned long long fsz = (unsigned long long)st.st_size;

	int fd = open(dev, O_RDWR | O_SYNC);
	if (fd < 0) {
		perror("open mtd");
		return 1;
	}
	struct mtd_info_user info;
	if (ioctl(fd, MEMGETINFO, &info) != 0) {
		perror("MEMGETINFO");
		return 1;
	}
	if (info.type != MTD_NANDFLASH && info.type != MTD_MLCNANDFLASH) {
		fprintf(stderr, "refusing: %s is not NAND (type=%u)\n", dev, info.type);
		return 2;
	}
	const unsigned long long ebs = info.erasesize;
	int g100p_env = 0;
	if (strcmp(dev, "/dev/mtd1") == 0 && off < 0x300000ULL) {
		g100p_env = (info.size == 0x300000U && ebs == 0x20000ULL &&
			     off == 0x280000ULL && lim == 0x20000ULL);
		if (!g100p_env) {
			fprintf(stderr, "REFUSED: /dev/mtd1 offset 0x%llx limit 0x%llx < 0x300000 (u-boot code!)\n",
				off, lim);
			return 3;
		}
	}
	if (ebs == 0 || (off % ebs) != 0 || (lim % ebs) != 0) {
		fprintf(stderr, "unaligned off=0x%llx limit=0x%llx erasesize=0x%llx\n", off, lim, ebs);
		return 2;
	}
	if (off + lim > info.size) {
		fprintf(stderr, "out of range: off+limit=0x%llx > mtd.size=0x%x\n", off + lim, info.size);
		return 2;
	}
	if (fsz > lim) {
		fprintf(stderr, "file (0x%llx B) larger than limit (0x%llx B)\n", fsz, lim);
		return 2;
	}

	unsigned char *buf = malloc(ebs), *rb = malloc(ebs);
	if (!buf || !rb) {
		fprintf(stderr, "oom\n");
		return 1;
	}

	unsigned long long done = 0, cur = off, skipped = 0;
	while (done < fsz) {
		if (cur + ebs > off + lim) {
			fprintf(stderr, "ran out of good blocks inside limit (written 0x%llx of 0x%llx)\n", done, fsz);
			return 1;
		}
		loff_t pos = (loff_t)cur;
		int bad = ioctl(fd, MEMGETBADBLOCK, &pos);
		if (bad < 0) {
			perror("MEMGETBADBLOCK");
			return 1;
		}
		if (bad > 0) {
			if (g100p_env) {
				fprintf(stderr, "env block 0x%llx is BAD; aborting\n", cur);
				return 1;
			}
			fprintf(stderr, "skip bad block at 0x%llx\n", cur);
			skipped++;
			cur += ebs;
			continue;
		}

		size_t want = (fsz - done) < ebs ? (size_t)(fsz - done) : (size_t)ebs;
		memset(buf, 0xff, ebs);
		if (pread(in, buf, want, (off_t)done) != (ssize_t)want) {
			perror("read input");
			return 1;
		}

		struct erase_info_user ei = { .start = (uint32_t)cur, .length = (uint32_t)ebs };
		if (ioctl(fd, MEMERASE, &ei) != 0) {
			fprintf(stderr, "MEMERASE failed at 0x%llx: %s\n", cur, strerror(errno));
			return 1;
		}

		for (unsigned long long p = 0; p < ebs; p += info.writesize) {
			if (all_ff(buf + p, info.writesize))
				continue;
			if (pwrite(fd, buf + p, info.writesize, (off_t)(cur + p)) != (ssize_t)info.writesize) {
				fprintf(stderr, "write failed at 0x%llx: %s\n", cur + p, strerror(errno));
				return 1;
			}
		}

		if (pread(fd, rb, ebs, (off_t)cur) != (ssize_t)ebs) {
			fprintf(stderr, "readback failed at 0x%llx: %s\n", cur, strerror(errno));
			return 1;
		}
		if (memcmp(buf, rb, ebs) != 0) {
			fprintf(stderr, "VERIFY MISMATCH at block 0x%llx\n", cur);
			return 1;
		}

		done += want;
		cur += ebs;
	}

	close(fd);
	close(in);
	printf("OK: dev=%s off=0x%llx bytes=0x%llx end=0x%llx skipped_bad=%llu verified\n",
	       dev, off, fsz, cur, skipped);
	return 0;
}
