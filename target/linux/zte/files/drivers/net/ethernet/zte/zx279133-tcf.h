/* SPDX-License-Identifier: GPL-2.0-only */
/* G100S, ZX279133 only. Private to zx279133-woe.c.
 * Caller serializes the entire operation, including the shared SCH gate,
 * and owns cold-start quiescence, QMG readiness and the cleared DMA carveout.
 * No device discovery, traffic admission, queue shaping or power policy here.
 */
#ifndef ZX279133_TCF_H
#define ZX279133_TCF_H

#define ZX133_TCF_GATE		0x00b8U
#define ZX133_TCF_EXT		0x018cU
#define ZX133_TCF_DESC		0x0190U
#define ZX133_TCF_CMD		0x2c814U
#define ZX133_TCF_DONE		0x2c818U
#define ZX133_TCF_DATA		0x2c81cU
#define ZX133_TCF_MODE		0x4074U /* WOE-relative from here */
#define ZX133_TCF_ENABLE	0x4754U
#define ZX133_TCF_QIDS		384U

struct zx133_tcf_section {
	u16 end;
	u8 code;
	u8 ring;
};

/* First six sections are the OEM 4-entry special groups. Only sections
 * 6 and 7 are for station allocation. Correct only the unused endpoints
 * 8/9: 143,183 would move the descriptor allocator backwards after 191.
 */
static const struct zx133_tcf_section zx133_tcf_layout[] = {
	{   3, 0, 0 }, {   7, 0, 1 }, {  11, 0, 2 }, {  15, 0, 3 },
	{  19, 0, 4 }, {  23, 0, 5 }, {  63, 4, 0 }, { 191, 7, 2 },
	{ 199, 0, 2 }, { 207, 0, 2 }, { 223, 0, 4 }, { 263, 0, 4 },
	{ 303, 0, 0 }, { 343, 0, 0 }, { 383, 0, 0 },
};

static int zx133_tcf_bases(phys_addr_t pa, size_t len, u32 *bases)
{
	const struct zx133_tcf_section *s;
	unsigned int i, first = 0;
	u32 bytes;

	if (!pa || (pa & 255) || !len || pa > U32_MAX ||
	    len - 1 > U32_MAX - pa)
		return -EINVAL;

	for (i = 0; i < ARRAY_SIZE(zx133_tcf_layout); i++) {
		s = &zx133_tcf_layout[i];
		if (s->end < first || s->end >= ZX133_TCF_QIDS ||
		    s->code > 7 || s->ring >= 6 ||
		    (i >= 6 && ((s->end + 1) & 7)))
			return -EINVAL;
		/* <=384 queues, <=8192 descriptors each. OEM 16-byte
		 * descriptor, next 256-byte boundary even on exact fits.
		 */
		bytes = (s->end + 1U - first) * (64U << s->code) * 16U + 256U;
		if (bytes > len)
			return -ENOSPC;
		bases[i] = (u32)pa;
		pa += bytes;
		len -= bytes;
		first = s->end + 1U;
	}
	return first == ZX133_TCF_QIDS ? 0 : -EINVAL;
}

/* Nothing but a fixed field identifier and masked control words. No
 * host addresses, frames or station identifiers in the failure log. */
#ifdef __KERNEL__
#define TCF_REPORT(fmt, ...) pr_warn_ratelimited("G100S TCF " fmt, ##__VA_ARGS__)
#else
#define TCF_REPORT(fmt, ...) do { } while (0)
#endif

static int zx133_tcf_update(void __iomem *reg, u32 mask, u32 value)
{
	u32 v = readl(reg);

	if ((v ^ value) & mask)
		writel((v & ~mask) | (value & mask), reg);
	{
		u32 got = readl(reg);

		if (!((got ^ value) & mask))
			return 0;
		TCF_REPORT("readback mask=%08x previous=%08x expected=%08x got=%08x\n",
			   mask, v & mask, value & mask, got & mask);
		return -EIO;
	}
}

static int zx133_tcf_wait(void __iomem *nppt)
{
	u32 v;
	int ret;

	ret = readl_poll_timeout_atomic(nppt + ZX133_TCF_DONE, v,
					v & BIT(0), 1, 100);
	if (ret)
		return ret;
	return v == U32_MAX ? -EIO : 0;
}

/* Table 0 = four-bit dequeue selector. Table 1 = queue count, read only.
 * Busy polling must never return success on timeout or all-ones MMIO.
 * The command is issued before the data write, not the other way round.
 */
static int zx133_tcf_ind(void __iomem *nppt, u16 qid, bool count,
			 bool write, u32 *data)
{
	u32 cmd, v;
	int ret;

	if (qid >= ZX133_TCF_QIDS || (write && (count || *data > 15)))
		return -EINVAL;
	ret = zx133_tcf_wait(nppt);
	if (ret)
		return ret;
	cmd = readl(nppt + ZX133_TCF_CMD) & ~0xffc001ffU;
	cmd |= qid | (count ? BIT(22) : 0) | (write ? 0 : BIT(27));
	writel(cmd, nppt + ZX133_TCF_CMD);
	if (write)
		writel(*data, nppt + ZX133_TCF_DATA);
	ret = zx133_tcf_wait(nppt);
	if (ret || write)
		return ret;
	v = readl(nppt + ZX133_TCF_DATA);
	if (v == U32_MAX)
		return -EIO;
	*data = v & (count ? 0xffffU : 0xfU);
	return 0;
}

static int zx133_tcf_pending(void __iomem *nppt, u16 qid, u32 *count)
{
	u32 gate, value;
	int ret;

	if (!nppt || !count || qid >= ZX133_TCF_QIDS)
		return -EINVAL;
	if (readl(nppt + ZX133_TCF_EXT) & BIT(0))
		return -EOPNOTSUPP;
	gate = readl(nppt + ZX133_TCF_GATE);
	ret = zx133_tcf_update(nppt + ZX133_TCF_GATE, BIT(6), 0);
	if (!ret)
		ret = zx133_tcf_ind(nppt, qid, true, false, &value);
	if (zx133_tcf_update(nppt + ZX133_TCF_GATE, BIT(6), gate))
		return -EUCLEAN;
	if (!ret)
		*count = value;
	return ret;
}

enum zx133_tcf_pass {
	ZX133_TCF_APPLY,
	ZX133_TCF_VERIFY,
	ZX133_TCF_RESTORE,
};

struct zx133_tcf_state {
	u32 bases[ARRAY_SIZE(zx133_tcf_layout)];
	u32 saved[96];
	u8 old_sel[ZX133_TCF_QIDS];
	unsigned int saved_num;
	unsigned int sel_num;
	u32 delta;
};

/* Generate the same ordered set of fields for every pass. Backup only
 * original field values; never replay an entire shared register snapshot.
 */
static int zx133_tcf_words(void __iomem *nppt, void __iomem *woe,
			    struct zx133_tcf_state *st, enum zx133_tcf_pass pass)
{
	const struct zx133_tcf_section *s;
	unsigned int i, j, n = 0, section = 6;
	u32 qmg, desc, seq, bits, shift, mask, hi, lo;
	int err = 0;

#define TCF_WORD(reg, m, v) do {						\
	void __iomem *p_ = (reg);						\
	u32 m_ = (m), v_ = (v);						\
	if (n >= ARRAY_SIZE(st->saved))					\
		return -EOVERFLOW;					\
	if (pass == ZX133_TCF_RESTORE) {					\
		if (n < st->saved_num &&					\
		    zx133_tcf_update(p_, m_, st->saved[n]))			\
			err = -EUCLEAN;					\
	} else if (pass == ZX133_TCF_APPLY) {					\
		st->saved[n] = readl(p_) & m_;					\
		st->saved_num = n + 1;						\
		if (zx133_tcf_update(p_, m_, v_)) {				\
			TCF_REPORT("apply field=%u\n", n);			\
			return -EIO;						\
		}								\
	} else {								\
		u32 got_ = readl(p_);						\
		if ((got_ ^ v_) & m_) {						\
			TCF_REPORT("verify field=%u mask=%08x expected=%08x got=%08x\n", \
				   n, m_, v_ & m_, got_ & m_);			\
			return -EIO;						\
		}								\
	}									\
	n++;									\
} while (0)

	for (i = 0; i < ARRAY_SIZE(zx133_tcf_layout); i++) {
		TCF_WORD(nppt + 0x24188 + 4 * i, U32_MAX, st->bases[i]);
		TCF_WORD(woe + 0x4880 + 4 * i, U32_MAX, st->bases[i]);
	}
	for (i = 0; i < ARRAY_SIZE(zx133_tcf_layout); i += 2) {
		qmg = desc = seq = 0;
		mask = i == 14 ? 1U : 0x10001U;
		for (j = 0; j < 2 && i + j < ARRAY_SIZE(zx133_tcf_layout); j++) {
			s = &zx133_tcf_layout[i + j];
			shift = j * 16;
			qmg |= (s->end | ((u32)s->code << 9)) << shift;
			desc |= (s->code | ((u32)s->end << 3) |
				 ((u32)s->ring << 12)) << shift;
			seq |= (u32)s->end << shift;
		}
		TCF_WORD(nppt + 0x241c4 + 2 * i, 0xfffU * mask, qmg);
		TCF_WORD(woe + 0x48bc + 2 * i, 0x7fffU * mask, desc);
		/* 15 sections, 14 WSCH partition boundaries. The last
		 * queue is implicit: the 133 getter and diagnostic ABI
		 * both stop at seq_end[13]. QMG/DESCRD still require all
		 * 15 explicit limits, including the final 383 above.
		 */
		if (i < 14)
			TCF_WORD(nppt + 0x2c880 + 2 * i, 0x1ffU * mask, seq);
	}

	/* Timer fields are transposed: word=s%4, byte=s/4. */
	for (i = 0; i < 4; i++)
		TCF_WORD(nppt + 0x2c8cc + 4 * i,
			 i == 3 ? 0xffffffU : U32_MAX, 0x64646464U);
	TCF_WORD(nppt + 0x2c8c8, 0x3fffffffU, 0);
	for (i = 0; i < 2; i++)
		TCF_WORD(nppt + 0x2c8c0 + 4 * i, U32_MAX, 0x000a000aU);
	/* Only 0..14; template 15 belongs to recovery. */
	for (i = 0; i < 8; i++)
		TCF_WORD(nppt + 0x2c840 + 4 * i,
			 i == 7 ? 0x1ffU : 0x01ff01ffU,
			 i ? 0x00010001U : 0x00020001U);
	for (i = 0; i < 45; i += 8) {
		bits = mask = 0;
		for (j = 0; j < 8 && i + j < 45; j++) {
			while (section < ARRAY_SIZE(zx133_tcf_layout) &&
			       zx133_tcf_layout[section].end < 31 + (i + j) * 8)
				section++;
			if (section >= ARRAY_SIZE(zx133_tcf_layout))
				return -EINVAL;
			bits |= (u32)zx133_tcf_layout[section].ring << (4 * j);
			mask |= 7U << (4 * j);
		}
		TCF_WORD(nppt + 0x2c868 + (i / 8) * 4, mask, bits);
	}
	TCF_WORD(nppt + 0x2c824, 0x3fU, 0);

	/* Max of verified templates 0..14 is 2. Only the differing bits
	 * of the existing ZX133 threshold words are needed. Do not alter
	 * the caller's doorbell timing, token ranges or shaping rates.
	 */
	hi = 315U + 20U - 2U * st->delta;
	lo = 215U + 20U - 2U * st->delta;
	for (i = 0; i < 6; i++) {
		TCF_WORD(woe + 0x4a1c + 4 * i, 0x1ffU, hi);
		TCF_WORD(woe + 0x4a34 + 4 * i, 0xffU, lo);
	}
	for (i = 0; i < 3; i++)
		TCF_WORD(woe + 0x4c40 + 4 * i, 0xffU, lo);
#undef TCF_WORD
	return err;
}

static int zx133_tcf_check_format(void __iomem *nppt, void __iomem *woe,
				   bool enabled)
{
	u32 mode = readl(woe + ZX133_TCF_MODE);

	if ((readl(nppt + ZX133_TCF_EXT) & BIT(0)) != (enabled ? 0U : 1U) ||
	    !!(mode & BIT(2)) != enabled)
		return -EUCLEAN;
	if ((mode & 0x1000bU) != 0xbU || (readl(nppt + ZX133_TCF_DESC) & 7U) ||
	    (readl(woe + 0x40c0) & 0x7fU) != 16 ||
	    (readl(woe + 0x40c4) & 0xffU) != 76 ||
	    (readl(woe + 0x40c8) & 0x3fU) != 16)
		return -EINVAL;
	return 0;
}

static int zx133_tcf_selectors(void __iomem *nppt, struct zx133_tcf_state *st,
				bool restore)
{
	u32 value, expect;
	unsigned int q;
	int ret;

	for (q = 0; q < (restore ? st->sel_num : ZX133_TCF_QIDS); q++) {
		if (!restore) {
			ret = zx133_tcf_ind(nppt, q, false, false, &value);
			if (ret)
				return ret;
			st->old_sel[q] = value;
			st->sel_num = q + 1;
		}
		if (!st->old_sel[q])
			continue;
		value = restore ? st->old_sel[q] : 0;
		ret = zx133_tcf_ind(nppt, q, false, true, &value);
		if (ret)
			return ret;
	}
	/* Independent full pass also catches shared-RAM or address aliases. */
	for (q = 0; q < (restore ? st->sel_num : ZX133_TCF_QIDS); q++) {
		ret = zx133_tcf_ind(nppt, q, false, false, &value);
		if (ret)
			return ret;
		expect = restore ? st->old_sel[q] : 0;
		if (value != expect) {
			TCF_REPORT("selector qid=%u restore=%u wanted=%u actual=%u\n",
				   q, restore, expect, value);
			return -EIO;
		}
	}
	return 0;
}

/* Run once after the MT7993 EXT baseline and before enabling ANY TX ring.
 * The caller also excludes live STAIDs and SER, and will not enable WOE on
 * -EUCLEAN. A nonzero result must never publish a TCF route.
 */
static int zx133_tcf_prepare(void __iomem *nppt, void __iomem *woe,
			     phys_addr_t pa, size_t len)
{
	struct zx133_tcf_state st = {};
	u32 gate;
	int ret;

	if (!nppt || !woe)
		return -EINVAL;
	if (readl(woe + ZX133_TCF_ENABLE) & 0x7fffU)
		return -EBUSY;
	ret = zx133_tcf_check_format(nppt, woe, false);
	if (ret)
		return ret;
	ret = zx133_tcf_bases(pa, len, st.bases);
	if (ret)
		return ret;

	gate = readl(nppt + ZX133_TCF_GATE);
	ret = zx133_tcf_update(nppt + ZX133_TCF_GATE, BIT(6), 0);
	if (ret)
		goto out;
	ret = zx133_tcf_wait(nppt);
	if (ret) {
		TCF_REPORT("preflight done status=%d\n", ret);
		goto out;
	}
	st.delta = readl(woe + 0x48e4) & 15U;
	ret = zx133_tcf_words(nppt, woe, &st, ZX133_TCF_APPLY);
	if (!ret) {
		ret = zx133_tcf_selectors(nppt, &st, false);
		if (ret)
			TCF_REPORT("selector scan done=%u status=%d\n",
				   st.sel_num, ret);
	}
	if (!ret)
		ret = zx133_tcf_words(nppt, woe, &st, ZX133_TCF_VERIFY);
	if (!ret && st.saved_num != 90)
		ret = -EIO;
	if (!ret && (readl(woe + ZX133_TCF_ENABLE) & 0x7fffU))
		ret = -EUCLEAN;
	if (!ret)
		ret = zx133_tcf_update(nppt + ZX133_TCF_EXT, BIT(0), 0);
	if (!ret)
		ret = zx133_tcf_update(woe + ZX133_TCF_MODE, BIT(2), BIT(2));
	if (!ret && zx133_tcf_check_format(nppt, woe, true))
		ret = -EIO;
	if (!ret) {
		if (!zx133_tcf_update(nppt + ZX133_TCF_GATE, BIT(6), gate))
			return 0;
		ret = -EIO;
	}

	TCF_REPORT("cold failure status=%d fields=%u selectors=%u ext=%u mode=%u\n",
		   ret, st.saved_num, st.sel_num, readl(nppt + ZX133_TCF_EXT) & 1,
		   readl(woe + ZX133_TCF_MODE) & 4);
	/* Fail closed. Never change live ring assignments on a violated
	 * caller precondition. Leave the reserved DDR owned on -EUCLEAN.
	 */
	if (readl(woe + ZX133_TCF_ENABLE) & 0x7fffU) {
		ret = -EUCLEAN;
		goto out;
	}
	if (zx133_tcf_update(woe + ZX133_TCF_MODE, BIT(2), 0))
		ret = -EUCLEAN;
	if (zx133_tcf_update(nppt + ZX133_TCF_EXT, BIT(0), BIT(0)))
		ret = -EUCLEAN;
	if (zx133_tcf_check_format(nppt, woe, false)) {
		ret = -EUCLEAN;
		goto out;
	}
	if (zx133_tcf_update(nppt + ZX133_TCF_GATE, BIT(6), 0)) {
		ret = -EUCLEAN;
		goto out;
	}
	if (st.sel_num && zx133_tcf_selectors(nppt, &st, true))
		ret = -EUCLEAN;
	if (zx133_tcf_words(nppt, woe, &st, ZX133_TCF_RESTORE))
		ret = -EUCLEAN;
out:
	if (zx133_tcf_update(nppt + ZX133_TCF_GATE, BIT(6), gate))
		return -EUCLEAN;
	return ret;
}

#endif /* ZX279133_TCF_H */
