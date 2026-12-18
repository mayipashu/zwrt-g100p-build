/* SPDX-License-Identifier: GPL-2.0-only */
/* Synthetic NPPT/WOE memory only. Never maps an OS resource or runs firmware. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#ifndef EUCLEAN
#define EUCLEAN 117
#endif
#define __iomem
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t phys_addr_t;
#define U32_MAX UINT32_MAX
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define BIT(n) (1UL << (n))
#define W 0x200000U
#define LEN 0x1200000U
#define GATE 0xb8U
#define EXT 0x18cU
#define CMD 0x2c814U
#define DONE 0x2c818U
#define DATA 0x2c81cU
#define MODE (W+0x4074U)
#define ENA (W+0x4754U)
#define WORD(a) (mmio[(a) / 4])
#define NP ((void *)mmio)
#define WO ((void *)&WORD(W))
#define BASE 0x95000000ULL

static const struct expectation {
	u32 addr, mask, value;
	bool base;
} oracle[] = {
	/* Independent fixed ZX279133 field oracle, with the corrected
	 * unused endpoints. Last column: add the supplied physical base.
	 */
	{ 0x024188U, 0xffffffffU, 0x00000000U, true },
	{ 0x02418cU, 0xffffffffU, 0x00001100U, true },
	{ 0x024190U, 0xffffffffU, 0x00002200U, true },
	{ 0x024194U, 0xffffffffU, 0x00003300U, true },
	{ 0x024198U, 0xffffffffU, 0x00004400U, true },
	{ 0x02419cU, 0xffffffffU, 0x00005500U, true },
	{ 0x0241a0U, 0xffffffffU, 0x00006600U, true },
	{ 0x0241a4U, 0xffffffffU, 0x000a6700U, true },
	{ 0x0241a8U, 0xffffffffU, 0x010a6800U, true },
	{ 0x0241acU, 0xffffffffU, 0x010a8900U, true },
	{ 0x0241b0U, 0xffffffffU, 0x010aaa00U, true },
	{ 0x0241b4U, 0xffffffffU, 0x010aeb00U, true },
	{ 0x0241b8U, 0xffffffffU, 0x010b8c00U, true },
	{ 0x0241bcU, 0xffffffffU, 0x010c2d00U, true },
	{ 0x0241c0U, 0xffffffffU, 0x010cce00U, true },
	{ 0x0241c4U, 0x0fff0fffU, 0x00070003U, false },
	{ 0x0241c8U, 0x0fff0fffU, 0x000f000bU, false },
	{ 0x0241ccU, 0x0fff0fffU, 0x00170013U, false },
	{ 0x0241d0U, 0x0fff0fffU, 0x0ebf083fU, false },
	{ 0x0241d4U, 0x0fff0fffU, 0x00cf00c7U, false },
	{ 0x0241d8U, 0x0fff0fffU, 0x010700dfU, false },
	{ 0x0241dcU, 0x0fff0fffU, 0x0157012fU, false },
	{ 0x0241e0U, 0x00000fffU, 0x0000017fU, false },
	{ 0x02c824U, 0x0000003fU, 0x00000000U, false },
	{ 0x02c840U, 0x01ff01ffU, 0x00020001U, false },
	{ 0x02c844U, 0x01ff01ffU, 0x00010001U, false },
	{ 0x02c848U, 0x01ff01ffU, 0x00010001U, false },
	{ 0x02c84cU, 0x01ff01ffU, 0x00010001U, false },
	{ 0x02c850U, 0x01ff01ffU, 0x00010001U, false },
	{ 0x02c854U, 0x01ff01ffU, 0x00010001U, false },
	{ 0x02c858U, 0x01ff01ffU, 0x00010001U, false },
	{ 0x02c85cU, 0x000001ffU, 0x00000001U, false },
	{ 0x02c868U, 0x77777777U, 0x22200000U, false },
	{ 0x02c86cU, 0x77777777U, 0x22222222U, false },
	{ 0x02c870U, 0x77777777U, 0x42222222U, false },
	{ 0x02c874U, 0x77777777U, 0x00444444U, false },
	{ 0x02c878U, 0x77777777U, 0x00000000U, false },
	{ 0x02c87cU, 0x00077777U, 0x00000000U, false },
	{ 0x02c880U, 0x01ff01ffU, 0x00070003U, false },
	{ 0x02c884U, 0x01ff01ffU, 0x000f000bU, false },
	{ 0x02c888U, 0x01ff01ffU, 0x00170013U, false },
	{ 0x02c88cU, 0x01ff01ffU, 0x00bf003fU, false },
	{ 0x02c890U, 0x01ff01ffU, 0x00cf00c7U, false },
	{ 0x02c894U, 0x01ff01ffU, 0x010700dfU, false },
	{ 0x02c898U, 0x01ff01ffU, 0x0157012fU, false },
	/* No seq_end[14]: the fixed last queue is 383. */
	{ 0x02c8c0U, 0xffffffffU, 0x000a000aU, false },
	{ 0x02c8c4U, 0xffffffffU, 0x000a000aU, false },
	{ 0x02c8c8U, 0x3fffffffU, 0x00000000U, false },
	{ 0x02c8ccU, 0xffffffffU, 0x64646464U, false },
	{ 0x02c8d0U, 0xffffffffU, 0x64646464U, false },
	{ 0x02c8d4U, 0xffffffffU, 0x64646464U, false },
	{ 0x02c8d8U, 0x00ffffffU, 0x00646464U, false },
	{ 0x204880U, 0xffffffffU, 0x00000000U, true },
	{ 0x204884U, 0xffffffffU, 0x00001100U, true },
	{ 0x204888U, 0xffffffffU, 0x00002200U, true },
	{ 0x20488cU, 0xffffffffU, 0x00003300U, true },
	{ 0x204890U, 0xffffffffU, 0x00004400U, true },
	{ 0x204894U, 0xffffffffU, 0x00005500U, true },
	{ 0x204898U, 0xffffffffU, 0x00006600U, true },
	{ 0x20489cU, 0xffffffffU, 0x000a6700U, true },
	{ 0x2048a0U, 0xffffffffU, 0x010a6800U, true },
	{ 0x2048a4U, 0xffffffffU, 0x010a8900U, true },
	{ 0x2048a8U, 0xffffffffU, 0x010aaa00U, true },
	{ 0x2048acU, 0xffffffffU, 0x010aeb00U, true },
	{ 0x2048b0U, 0xffffffffU, 0x010b8c00U, true },
	{ 0x2048b4U, 0xffffffffU, 0x010c2d00U, true },
	{ 0x2048b8U, 0xffffffffU, 0x010cce00U, true },
	{ 0x2048bcU, 0x7fff7fffU, 0x10380018U, false },
	{ 0x2048c0U, 0x7fff7fffU, 0x30782058U, false },
	{ 0x2048c4U, 0x7fff7fffU, 0x50b84098U, false },
	{ 0x2048c8U, 0x7fff7fffU, 0x25ff01fcU, false },
	{ 0x2048ccU, 0x7fff7fffU, 0x26782638U, false },
	{ 0x2048d0U, 0x7fff7fffU, 0x483846f8U, false },
	{ 0x2048d4U, 0x7fff7fffU, 0x0ab80978U, false },
	{ 0x2048d8U, 0x00007fffU, 0x00000bf8U, false },
};
static u32 mmio[(W+0x5000)/4], initial[ARRAY_SIZE(mmio)], expected[ARRAY_SIZE(mmio)];
static u8 ram0[384], saved[384];
static unsigned int reads[384];
static u32 bad_reg, corrupt_qid, calls, writes, timeout_at, skip_restore, busy;
static bool wait_data, fail_done, bad_count, fail_gate_restore;
static u32 fail_verify, edits, selector_writes;
static unsigned int command_qid;

static u32 addr_of(void *p)
{
	uintptr_t a = (uintptr_t)p-(uintptr_t)mmio;
	assert(!(a&3) && a < sizeof(mmio));
	assert(a < 0x2c8dc || (a >= W && a < W+0x5000));
	/* No read or write to the undocumented fifteenth WSCH endpoint. */
	assert(a != 0x2c89c);
	return a;
}

static u32 readl(void *p)
{
	u32 a = addr_of(p);

	if (a == DONE) {
		assert(!(WORD(GATE)&BIT(6)));
		if (fail_done)
			return U32_MAX;
		if (timeout_at && calls == timeout_at)
			return 0;
		if (busy) {
			busy--;
			return 0;
		}
		return 1;
	}
	if (a == DATA && bad_count)
		return U32_MAX;
	/* Alter exactly one read on the final verification pass. */
	if (a == fail_verify && reads[383] >= 2) {
		fail_verify = 0;
		return WORD(a) ^ 1U;
	}
	return WORD(a);
}

static void writel(u32 v, void *p)
{
	u32 a=addr_of(p);

	writes++;
	if (a != CMD && a != DATA && a != GATE && a != MODE && a != EXT)
		edits++;
	if (a == GATE && fail_gate_restore && (v & BIT(6)))
		return;
	if (bad_reg == a) {
		bad_reg = 0;
		return;
	}
	if (a == GATE) {
		assert(!((v ^ WORD(GATE)) & ~BIT(6)));
	} else {
		assert(!(WORD(GATE)&BIT(6)));
	}
	if (a == EXT && (v&1) && skip_restore)
		return;
	if (a == EXT && !(v&1)) {
		for (unsigned int q=0;q<384;q++)
			assert(reads[q]>=2 && !ram0[q]);
		assert(!(WORD(MODE)&4));
	}
	if (a == MODE && (v&4))
		assert(!(WORD(EXT)&1));
	if (a == CMD) {
		u32 t=(v>>22)&31U;
		assert(!busy && !wait_data);
		assert(!((v ^ WORD(CMD)) & ~0xffc001ffU));
		calls++;
		command_qid=v&0x1ff;
		assert(command_qid<384 && t<=1 && !(v>>28));
		if (v&BIT(27)) {
			if (!t)
				reads[command_qid]++;
			WORD(DATA) = t ? 0x12340000U | (500U+command_qid) : ram0[command_qid];
			busy=1;
		} else {
			assert(t==0);
			wait_data=true;
		}
	} else if (a == DATA) {
		assert(wait_data && v<=15);
		selector_writes++;
		if (command_qid!=corrupt_qid)
			ram0[command_qid]=v;
		else
			corrupt_qid=U32_MAX;
		busy=1;
		wait_data=false;
	}
	WORD(a)=v;
}

#define readl_poll_timeout_atomic(addr, v, cond, delay, timeout) ({ \
	int rc_ = -ETIMEDOUT; \
	for (int i_=0;i_<(timeout);i_++) { \
		(v)=readl(addr); \
		if (cond) {rc_=0;break;} \
	} \
	rc_; \
})
#include "zx279133-tcf.h"

static void setup(phys_addr_t pa, u32 delta, bool gate)
{
	memset(mmio,0xa5,sizeof(mmio));
	WORD(GATE)=(WORD(GATE)&~BIT(6)) | (gate?BIT(6):0);
	WORD(EXT)|=1;
	WORD(0x190)&=~7U;
	WORD(MODE)=(WORD(MODE)&~0x1000fU)|0xb;
	WORD(ENA)&=~0x7fffU;
	WORD(W+0x40c0)=16;
	WORD(W+0x40c4)=76;
	WORD(W+0x40c8)=16;
	WORD(W+0x48e4)=(WORD(W+0x48e4)&~15U)|delta;
	for (u32 i=0;i<6;i++) {
		WORD(W+0x4a1c+4*i)=325-delta;
		WORD(W+0x4a34+4*i)=225-delta;
		if (i<3)
			WORD(W+0x4c40+4*i)=225-delta;
	}
	for (u32 i=0;i<384;i++)
		saved[i]=ram0[i]=(13*i+1)%16;
	memcpy(initial,mmio,sizeof(mmio));
	memcpy(expected,mmio,sizeof(mmio));
	for (size_t i=0;i<ARRAY_SIZE(oracle);i++) {
		const struct expectation *o=&oracle[i];
		u32 *word=&expected[o->addr/4];
		u32 value=o->value+(o->base?(u32)pa:0);
		assert(!(value&~o->mask));
		*word=(*word&~o->mask)|value;
	}
	for (u32 i=0;i<6;i++) {
		expected[(W+0x4a1c+4*i)/4]=(10-delta)*2+315;
		expected[(W+0x4a34+4*i)/4]=(10-delta)*2+215;
		if (i<3)
			expected[(W+0x4c40+4*i)/4]=(10-delta)*2+215;
	}
	expected[EXT/4]&=~1U;
	expected[MODE/4]|=4;
	calls=writes=timeout_at=bad_reg=skip_restore=busy=0;
	fail_verify = edits = selector_writes = 0;
	fail_done = bad_count = fail_gate_restore = false;
	corrupt_qid=U32_MAX;
	wait_data=false;
	memset(reads,0,sizeof(reads));
}

static void compare(bool ext)
{
	const u32 *wanted=ext?initial:expected;
	for (size_t i=0;i<ARRAY_SIZE(mmio);i++) {
		if (4*i == CMD || 4*i == DATA)
			continue; /* access port, not persistent RAM */
		if (mmio[i]!=wanted[i]) {
			fprintf(stderr,"word %zx: %08x wanted %08x\n",4*i,mmio[i],wanted[i]);
			assert(0);
		}
	}
	for (u32 q=0;q<384;q++)
		assert(ram0[q]==(ext?saved[q]:0));
}

static void test_registers(void)
{
	const u32 failed_writes[]={0x24188, W+0x489c, 0x241c4, W+0x48bc, 0x2c880,
		0x2c898,0x241e0,W+0x48d8,0x2c8cc,0x2c868,0x2c840,W+0x4a1c,W+0x4c40,EXT,MODE,GATE};
	u32 got=0x55;
	int ret;

	assert(ARRAY_SIZE(oracle)==75);
	for (u32 delta=0;delta<16;delta++) {
		phys_addr_t pa=BASE+(delta*0x100);
		setup(pa,delta,delta&1);
		assert(!zx133_tcf_prepare(NP,WO,pa,LEN));
		compare(false);
		for (u32 q=0;q<384;q++) {
			u32 before=calls;
			assert(!zx133_tcf_pending(NP,q,&got));
			assert(got==500+q && calls==before+1);
		}
		compare(false);
		u32 before = writes;
		assert(zx133_tcf_prepare(NP,WO,pa,LEN)==-EUCLEAN);
		assert(writes == before);
		compare(false);
	}
	puts("PASS: 75 ELF-derived words, 15 TX thresholds, 384 selectors/counts, 16 deltas");
	setup(BASE,0,true);
	assert(zx133_tcf_prepare(NP,WO,BASE,0x10d6eff)==-ENOSPC);
	assert(zx133_tcf_prepare(NP,WO,BASE+1,LEN)==-EINVAL);
	assert(zx133_tcf_prepare(NP,WO,0,LEN)==-EINVAL);
	assert(zx133_tcf_prepare(NP,WO,BASE,0)==-EINVAL);
	assert(zx133_tcf_prepare(NP,WO,0x100000000ULL,LEN)==-EINVAL);
	assert(zx133_tcf_prepare(NP,WO,0xff000000ULL,LEN)==-EINVAL);
	assert(zx133_tcf_prepare(NULL,WO,BASE,LEN)==-EINVAL);
	assert(zx133_tcf_prepare(NP,NULL,BASE,LEN)==-EINVAL);
	assert(zx133_tcf_pending(NP,384,&got)==-EINVAL);
	assert(zx133_tcf_pending(NP,65535,&got)==-EINVAL);
	assert(zx133_tcf_pending(NP,1,NULL)==-EINVAL);
	assert(zx133_tcf_pending(NP,1,&got)==-EOPNOTSUPP);
	for (u32 i=0;i<15;i++) {
		WORD(ENA)|=BIT(i);
		assert(zx133_tcf_prepare(NP,WO,BASE,LEN)==-EBUSY);
		WORD(ENA)&=~BIT(i);
	}
	WORD(W+0x40c0)=32;
	assert(zx133_tcf_prepare(NP,WO,BASE,LEN)==-EINVAL);
	WORD(W+0x40c0)=16;
	assert(!writes);
	compare(true);
	assert(!zx133_tcf_prepare(NP,WO,BASE,0x10d6f00));
	compare(false);
	setup(0x100000000ULL-LEN,7,true);
	assert(!zx133_tcf_prepare(NP,WO,0x100000000ULL-LEN,LEN));
	compare(false);
	puts("PASS: bounds, exact-fit and 4 GiB edge, 32-byte format rejected, all ring guards");

	for (size_t i=0;i<ARRAY_SIZE(failed_writes);i++) {
		setup(BASE,4,true);
		bad_reg=failed_writes[i];
		ret=zx133_tcf_prepare(NP,WO,BASE,LEN);
		if (ret!=-EIO)
			fprintf(stderr,"fault %x returned %d\n",failed_writes[i],ret);
		assert(ret==-EIO);
		compare(true);
	}
	setup(BASE,2,true);
	corrupt_qid=191;
	assert(zx133_tcf_prepare(NP,WO,BASE,LEN)==-EIO);
	compare(true);
	setup(BASE,2,true);
	bad_reg=MODE;skip_restore=1;
	assert(zx133_tcf_prepare(NP,WO,BASE,LEN)==-EUCLEAN);
	assert(WORD(GATE)==initial[GATE/4]);
	puts("PASS: direct/RAM failure restores EXT, failed mode recovery returns EUCLEAN");

	setup(BASE,5,true);
	timeout_at=1;
	assert(zx133_tcf_prepare(NP,WO,BASE,LEN)==-ETIMEDOUT);
	compare(true);
	setup(BASE,6,true);
	assert(!zx133_tcf_prepare(NP,WO,BASE,LEN));
	got=0x55;
	timeout_at=calls+1;
	assert(zx133_tcf_pending(NP,383,&got)==-ETIMEDOUT);
	assert(got==0x55 && WORD(GATE)==initial[GATE/4]);
	compare(false);
	puts("PASS: timeouts restore gate, count output unchanged on error");
}

static void test_layout(void)
{
	static const u16 end[] = { 3, 7, 11, 15, 19, 23, 63, 191,
				  199, 207, 223, 263, 303, 343, 383 };
	static const u8 ring[] = { 0, 1, 2, 3, 4, 5, 0, 2, 2, 2, 4, 4, 0, 0, 0 };
	static const u32 offset[] = {
		0x0, 0x1100, 0x2200, 0x3300, 0x4400, 0x5500, 0x6600,
		0xa6700, 0x10a6800, 0x10a8900, 0x10aaa00, 0x10aeb00,
		0x10b8c00, 0x10c2d00, 0x10cce00, 0x10d6f00
	};
	u32 bases[ARRAY_SIZE(end)], first = 0;
	struct zx133_tcf_state state = {};
	u32 before;

	assert(ARRAY_SIZE(zx133_tcf_layout) == ARRAY_SIZE(end));
	assert(ZX133_TCF_QIDS == 384);
	assert(zx133_tcf_bases(BASE, LEN, bases) == 0);
	for (u32 i = 0; i < ARRAY_SIZE(end); i++) {
		u32 depth = i == 6 ? 1024 : i == 7 ? 8192 : 64;
		u32 span = (end[i] - first + 1) * depth * 16 + 256;

		assert(zx133_tcf_layout[i].ring == ring[i]);
		assert(zx133_tcf_layout[i].end == end[i]);
		assert(zx133_tcf_layout[i].code == (i == 6 ? 4 : i == 7 ? 7 : 0));
		assert(bases[i] == BASE + offset[i]);
		assert(bases[i] + span == BASE + offset[i+1]);
		first = end[i] + 1;
	}
	assert(first == 384 && offset[15] <= LEN);
	/* All data fields and indirect selectors already have their target
	 * values. Only the mode and indirect read commands need writes. */
	setup(BASE, 9, false);
	memcpy(mmio, expected, sizeof(mmio));
	WORD(EXT) |= 1;
	WORD(MODE) &= ~4U;
	memset(ram0, 0, sizeof(ram0));
	assert(zx133_tcf_prepare(NP, WO, BASE, LEN) == 0);
	assert(calls == 2*384 && !selector_writes && !edits);
	compare(false);
	memcpy(state.bases, bases, sizeof(bases));
	state.delta = 9;
	before = writes;
	assert(!zx133_tcf_words(NP, WO, &state, ZX133_TCF_VERIFY));
	WORD(0x24188) ^= 0x100;
	assert(zx133_tcf_words(NP, WO, &state, ZX133_TCF_VERIFY) == -EIO);
	assert(writes == before);
	WORD(0x24188) ^= 0x100;
	compare(false);
	puts("PASS: 15 sections, exact 0x10d6f00 extent and no-op verification");
}

static void test_read_errors(void)
{
	u32 depth = 0xcafed00d;
	u32 before;

	setup(BASE, 3, true);
	fail_done = true;
	assert(zx133_tcf_prepare(NP, WO, BASE, LEN) == -EIO);
	assert(!calls && !edits && !selector_writes);
	compare(true);

	setup(BASE, 5, true);
	fail_verify = 0x24188;
	assert(zx133_tcf_prepare(NP, WO, BASE, LEN) == -EIO);
	assert(!fail_verify);
	compare(true);

	setup(BASE, 0, true);
	assert(!zx133_tcf_prepare(NP, WO, BASE, LEN));
	before = calls;
	fail_done = true;
	assert(zx133_tcf_pending(NP, 25, &depth) == -EIO);
	assert(depth == 0xcafed00d && calls == before);
	compare(false);
	fail_done = false;
	bad_count = true;
	assert(zx133_tcf_pending(NP, 65, &depth) == -EIO);
	assert(depth == 0xcafed00d && calls == before + 1);
	compare(false);
	bad_count = false;
	fail_gate_restore = true;
	assert(zx133_tcf_pending(NP, 191, &depth) == -EUCLEAN);
	assert(depth == 0xcafed00d && !(WORD(GATE) & BIT(6)));
	puts("PASS: failed verification, all-ones reads and gate recovery");
}

/* Minimal kernel type shims. The allocator, matching logic, TID route,
 * retire and drain checks below all come from the production header. */
#define ETH_ALEN 6
#define ether_addr_equal(a,b) (memcmp((a),(b),ETH_ALEN) == 0)
#define ether_addr_copy(a,b) memcpy((a),(b),ETH_ALEN)
#include "tcf_test_constants.h"
struct zx279133_wifi_sta_entry {
	u16 wcid, sta_slot;
	u8 vport, bss_idx, band_idx, mac[ETH_ALEN];
	bool valid, mld5;
};
#include "zx279133-tcf-queue.h"

static struct zx133_tcf_book book, previous;

static struct zx279133_wifi_sta_entry station(unsigned int slot, u8 band, bool mld)
{
	struct zx279133_wifi_sta_entry s = {
		.wcid = 512 + slot, .sta_slot = slot, .vport = 16 + slot % 31,
		.band_idx = band, .bss_idx = 2 + band,
		.mac = { 2, 0, 0, band, 1, slot }, .valid = true, .mld5 = mld,
	};

	return s;
}

static void reset_book(void)
{
	memset(&book, 0, sizeof(book));
	book.enabled = true;
}

/* Include all eight TIDs, the opposite band and the no-output-on-error contract. */
static void routes(unsigned int slot, u8 band, u32 expected_qid)
{
	for (unsigned int t = 0; t < 8; t++) {
		u32 out = U32_MAX;
		u16 tid = slot * 8 + t;
		int ret = zx133_tcf_route(&book, tid, band, &out);

		if (expected_qid)
			assert(ret == 0 && out == expected_qid);
		else
			assert(ret < 0 && out == U32_MAX);
		out = U32_MAX;
		assert(zx133_tcf_route(&book, tid, band ^ 1, &out) < 0);
		assert(out == U32_MAX);
	}
}

static void multicast(void)
{
	routes(148, 0, 24);
	routes(149, 1, 64);
	assert(!book.busy[24] && !book.busy[64]);
	assert(!book.retired_port[24] && !book.retired_port[64]);
}

static void test_capacity(void)
{
	for (u8 band = 0; band <= 1; band++) {
		unsigned int first = band ? 65 : 25, count = band ? 127 : 39;
		struct zx279133_wifi_sta_entry extra = station(count, band, false);
		struct zx279133_wifi_sta_entry other = station(count + 1, band ^ 1, false);
		struct zx279133_wifi_sta_entry old = station(3, band, false);

		reset_book();
		multicast();
		for (unsigned int slot = 0; slot < count; slot++) {
			struct zx279133_wifi_sta_entry s = station(slot, band, false);
			unsigned int q = first + slot;

			assert(!book.busy[q]);
			assert(zx133_tcf_pin(&book, &s) == 0);
			assert(book.busy[q] && book.owner[slot].qid == q);
			previous = book;
			assert(zx133_tcf_pin(&book, &s) == 0);
			assert(!memcmp(&book, &previous, sizeof(book)));
			routes(slot, band, q);
		}
		assert(book.binds == count);
		assert(zx133_tcf_pin(&book, &extra) == -ENOSPC);
		assert(book.exhausted == 1 && book.binds == count);
		assert(!book.owner[count].qid);
		routes(count, band, 0);
		for (unsigned int slot = 0; slot < count; slot++)
			routes(slot, band, first + slot);
		multicast();

		/* Exhaustion of one band cannot force the other to its MC queue. */
		assert(!zx133_tcf_pin(&book, &other));
		routes(count + 1, band ^ 1, band ? 25 : 65);
		old.valid = false;
		assert(zx133_tcf_unpin(&book, &old, false) == -EAGAIN);
		assert(book.waits == 1 && !book.retired && book.busy[first+3]);
		assert(zx133_tcf_pin(&book, &extra) == -ENOSPC);
		assert(!zx133_tcf_unpin(&book, &old, true));
		assert(!book.busy[first+3] && !book.retired_port[first+3]);
		assert(book.retired == 1);
		assert(!zx133_tcf_pin(&book, &extra));
		assert(!zx133_tcf_unpin(&book, &old, true)); /* idempotent */
		routes(count, band, first + 3);
		multicast();
	}
	puts("PASS: 39 + 127 distinct station QIDs, all TIDs, ENOSPC and MC isolation");
}

static void reject_stale(struct zx279133_wifi_sta_entry stale)
{
	previous = book;
	assert(zx133_tcf_pin(&book, &stale) == -ESTALE);
	assert(zx133_tcf_unpin(&book, &stale, false) == -ESTALE);
	assert(zx133_tcf_unpin(&book, &stale, true) == -ESTALE);
	assert(!memcmp(&book, &previous, sizeof(book)));
}

static void test_owner(void)
{
	struct zx279133_wifi_sta_entry s = station(147, 1, true), bad;
	u32 q = U32_MAX;

	reset_book();
	book.enabled = false;
	assert(zx133_tcf_pin(&book, &s) == -EINVAL);
	assert(zx133_tcf_route(&book, 1192, 1, &q) == -EINVAL);
	assert(zx133_tcf_unpin(&book, &s, true) == -EINVAL);
	assert(zx133_tcf_reap(&book, 191, s.vport, true) == -ESTALE);
	book.enabled = true;
	assert(zx133_tcf_route(&book, 1200, 0, &q) == -EINVAL);
	assert(zx133_tcf_route(&book, UINT16_MAX, 1, &q) == -EINVAL);
	assert(zx133_tcf_route(&book, 0, 2, &q) == -EINVAL && q == U32_MAX);
	for (unsigned int slot = 148; slot <= 150; slot++) {
		bad = station(slot, slot & 1, false);
		assert(zx133_tcf_pin(&book, &bad) == -EINVAL);
		assert(zx133_tcf_unpin(&book, &bad, true) == -EINVAL);
	}
	bad = s;
	bad.valid = false;
	assert(zx133_tcf_pin(&book, &bad) == -EINVAL);
	bad = s;
	bad.band_idx = 2;
	assert(zx133_tcf_pin(&book, &bad) == -EINVAL);
	assert(!book.binds);
	assert(!zx133_tcf_pin(&book, &s));
	bad = s; bad.bss_idx++; reject_stale(bad);
	bad = s; bad.mld5 = false; reject_stale(bad);
	bad = s; bad.mac[5] ^= 1; reject_stale(bad);
	bad = s; bad.wcid++; reject_stale(bad);
	bad = s; bad.vport--; reject_stale(bad);
	bad = s; bad.band_idx = 0; reject_stale(bad);
	routes(147, 1, 65);

	/* A stale or corrupt software record must not expose a reserved,
	 * unowned or fenced QID, even if a caller asks for all eight TIDs. */
	previous = book;
	book.owner[147].qid = 64;
	book.busy[64] = true;
	routes(147, 1, 0);
	book = previous;
	book.owner[147].qid = 192;
	routes(147, 1, 0);
	book = previous;
	book.busy[65] = false;
	routes(147, 1, 0);
	book = previous;
	book.retired_port[65] = s.vport;
	routes(147, 1, 0);
	book = previous;
	routes(147, 1, 65);
	puts("PASS: stale owners, BSS changes, invalid slots, bands and TID bounds");
}

static void test_retire(void)
{
	for (u8 band = 0; band <= 1; band++) {
		struct zx279133_wifi_sta_entry mld = station(0, band, true);
		struct zx279133_wifi_sta_entry replacement = station(1, band, false);
		struct zx279133_wifi_sta_entry next = station(2, band, false);
		u32 q = band ? 65 : 25, count = U32_MAX;

		reset_book();
		mld.vport = band ? 46 : 16;
		assert(!zx133_tcf_pin(&book, &mld));
		assert(zx133_tcf_reap(&book, q, mld.vport, true) == -ESTALE);
		assert(zx133_tcf_reap(&book, 192, mld.vport, true) == -ESTALE);

		/* Run a real indirect count read against simulated NPPT MMIO. */
		setup(BASE, 1, true);
		assert(!zx133_tcf_prepare(NP, WO, BASE, LEN));
		assert(!zx133_tcf_pending(NP, q, &count) && count == 500 + q);
		mld.valid = false;
		assert(zx133_tcf_unpin(&book, &mld, count == 0) == -EAGAIN);
		assert(book.owner[0].qid == q && book.busy[q] && !book.retired_port[q]);
		assert(book.waits == 1 && book.retired == 0);
		assert(!zx133_tcf_unpin(&book, &mld, true));
		assert(!book.owner[0].qid && book.busy[q] && book.retired_port[q] == mld.vport);
		routes(0, band, 0);
		assert(!zx133_tcf_pin(&book, &replacement));
		routes(1, band, q+1);
		assert(zx133_tcf_reap(&book, q, 0, true) == -ESTALE);
		assert(zx133_tcf_reap(&book, q, mld.vport ^ 1, true) == -ESTALE);
		assert(zx133_tcf_reap(&book, q, mld.vport, false) == -EAGAIN);
		assert(book.busy[q] && book.retired_port[q] == mld.vport);
		assert(!zx133_tcf_reap(&book, q, mld.vport, true));
		assert(!book.busy[q] && !book.retired_port[q]);
		assert(!zx133_tcf_pin(&book, &next));
		assert(zx133_tcf_reap(&book, q, mld.vport, true) == -ESTALE);
		routes(2, band, q);
		routes(1, band, q+1);
		multicast();
	}
	puts("PASS: pending descriptors, MLD fence, stale reaper, drain and reuse");
}

int main(int argc, char **argv)
{
	assert(argc == 2);
	if (!strcmp(argv[1], "registers"))
		test_registers();
	else if (!strcmp(argv[1], "layout"))
		test_layout();
	else if (!strcmp(argv[1], "read-errors"))
		test_read_errors();
	else if (!strcmp(argv[1], "capacity"))
		test_capacity();
	else if (!strcmp(argv[1], "owner"))
		test_owner();
	else if (!strcmp(argv[1], "retire"))
		test_retire();
	else
		return 2;
	return 0;
}
