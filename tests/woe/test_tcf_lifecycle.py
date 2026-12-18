# SPDX-License-Identifier: GPL-2.0-only
"""Run the actual cold mode selection, idleness and paired reset on host MMIO."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
if __package__:
    from .test_backend import body, build_sources
else:
    from test_backend import body, build_sources
HERE=Path(__file__).absolute().parent
H=HERE.parents[1]/'target/linux/zte/files/drivers/net/ethernet/zte'
SHIM=r'''
#define lockdep_assert_held(x) do {assert(*(x));} while(0)
#define mutex_lock(x) do {assert(!*(x));*(x)=true;}while(0)
#define mutex_unlock(x) do {assert(*(x));*(x)=false;}while(0)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define ZX133_WOE_TX_RING_EN 0x4754
#define ZX133_WOE_RX_RING_EN 0x5000
#define ZX133_WOE_CTRL 0x4000
#define ZX133_WOE_TX_SER_MODE 0x474c
#define ZX133_WOE_RX_RING_SER_EN 0x5004
#define ZX133_NPPT_WOE_TX_BAND_DROP 0x198
#define ZX279133_QMG_RAM_DONE 0x24004
#define ZX279133_QMG_RAM_MASK 31
#define dev_warn(...) ((void)0)
#define dev_info(...) ((void)0)
#define dma_wmb() ((void)0)
#define IS_ERR_OR_NULL(x) (!(x))
#define MEMREMAP_WC 1
struct zte_woe_port_ctx {bool initialized,wifi_ops,enabled,ser_held,needs_tx_reset;u16 chip_id;};
struct soc {u32 num_ports;};
struct zte_woe_dev {
    bool tcf_fenced,tcf_enabled,lock,fmt_133_programmed,tkpla_initialized,pair_ready;
    u32 shared_irq_users;
    struct zte_woe_port_ctx ports[2];
    struct soc *soc;
    phys_addr_t tcf_pa;
    size_t tcf_size;
    void *tcf_virt,*base;
};
struct zx279133_eth {
    bool datapath_lock, np_ind_lock, hardware_prepared, qmg_prepared, woe_sch_prepared, woe_ext_desc_32b;
    struct zx133_tcf_book tcf;
    void *base;
};
static struct zx279133_eth e;
static struct zte_woe_dev w, *g_zte_woe=&w;
static struct soc soc={.num_ports=2};
static bool fail_map, entries;
static int reset_fail, tx_ready, resets, stuck_ser;
static unsigned char pool[LEN];
static bool zx279133_wifi_woe_tables_empty(void) {return !entries;}
static void *mapping(phys_addr_t pa,size_t n) {
    assert(pa==BASE && n==LEN && (WORD(ENA)&0x7fff)==0);
    return fail_map ? NULL : pool;
}
#define devm_memremap(dev,pa,n,type) mapping(pa,n)
static u32 zx279133_nppt_gate_get(struct zx279133_eth *eth, u32 mask) {
    assert(eth->datapath_lock && eth->np_ind_lock && mask==64);
    u32 saved=WORD(GATE)&mask;
    WORD(GATE)&=~mask; return saved;
}
static void zx279133_nppt_gate_put(struct zx279133_eth *eth, u32 gate) {
    assert(eth->datapath_lock && eth->np_ind_lock);
    WORD(GATE)|=gate;
}
static int woe_get_ser_tx_ready(unsigned i) {return tx_ready & BIT(i);}
static int woe_set_ser_mode(unsigned i,int val) {
    w.ports[i].ser_held=val;
    if (val) WORD(ZX133_NPPT_WOE_TX_BAND_DROP)|=BIT(i);
    else if (!stuck_ser) WORD(ZX133_NPPT_WOE_TX_BAND_DROP)&=~BIT(i);
    return 0;
}
static int woe_ser_reset_tx(unsigned i) {
    assert(!w.ports[0].enabled && !w.ports[1].enabled && w.ports[0].ser_held && w.ports[1].ser_held);
    resets++;
    if ((int)i==reset_fail) return -EIO;
    w.ports[i].needs_tx_reset=false;
    return 0;
}
'''
CASES=r'''
static void init_control(void) {
    setup(BASE,4,true);
    WORD(W+ZX133_WOE_RX_RING_EN)=0;
    WORD(W+ZX133_WOE_CTRL)=0;
    WORD(ZX279133_QMG_RAM_DONE)=31;
    WORD(ZX133_NPPT_WOE_TX_BAND_DROP)=0;
    WORD(W+ZX133_WOE_TX_SER_MODE)=0;WORD(W+ZX133_WOE_RX_RING_SER_EN)=0;
    stuck_ser=0;
    e=(struct zx279133_eth){.datapath_lock=true,.hardware_prepared=true,.qmg_prepared=true,
       .woe_sch_prepared=true,.base=NP};
    w=(struct zte_woe_dev){.tcf_pa=BASE,.tcf_size=LEN,.soc=&soc,.base=WO,
        .fmt_133_programmed=true,.tkpla_initialized=true};
    for(int i=0;i<2;i++)w.ports[i]=(struct zte_woe_port_ctx){
        .initialized=true,.wifi_ops=true,.chip_id=0x7993};
    fail_map=entries=false;tx_ready=3;reset_fail=-1;resets=0;occupied=-1;reads_total=0;
}
static void enter_ser(void) {
    WORD(ZX133_NPPT_WOE_TX_BAND_DROP)=3;
    for(int i=0;i<2;i++){
        w.ports[i].wifi_ops=false;
        w.ports[i].ser_held=w.ports[i].needs_tx_reset=true;
    }
}
int main(void) {
    init_control(); w.tcf_size=0;
    assert(!zx279133_tcf_start_locked(&e,true) && !writes && !reads_total);
    init_control();e.hardware_prepared=false;
    assert(zx279133_tcf_start_locked(&e,true)<0 && !reads_total && !writes);
    init_control();entries=true;
    assert(zx279133_tcf_start_locked(&e,true)<0 && !writes);
    init_control();WORD(ENA)|=1;
    assert(zx279133_tcf_start_locked(&e,true)<0 && !writes);
    init_control();WORD(0x24004)=30;
    assert(zx279133_tcf_start_locked(&e,true)<0 && !e.tcf.enabled);
    init_control();assert(!zx279133_tcf_start_locked(&e,false) && !e.tcf.enabled);
    init_control();WORD(ZX133_NPPT_WOE_TX_BAND_DROP)=1;assert(zx279133_tcf_start_locked(&e,true)<0);
    init_control();WORD(W+ZX133_WOE_RX_RING_SER_EN)=4;assert(zx279133_tcf_start_locked(&e,true)<0);
    init_control();fail_map=true;
    assert(!zx279133_tcf_start_locked(&e,true)&&!e.tcf.enabled&&e.tcf.status==-ENOMEM);
    init_control();bad_reg=0x24188;
    assert(!zx279133_tcf_start_locked(&e,true)&&!e.tcf.enabled&&e.tcf.status<0);
    init_control();bad_reg=MODE;skip_restore=1;
    assert(zx279133_tcf_start_locked(&e,true)==-EUCLEAN&&!e.tcf.enabled);
    init_control();occupied=65;
    assert(zx279133_tcf_start_locked(&e,true)<0 && !e.tcf.enabled);
    assert(w.tcf_fenced && zx279133_tcf_start_locked(&e,false)<0);
    init_control();assert(zx279133_tcf_start_locked(&e,true)==1);
    assert(zx279133_tcf_start_locked(&e,false)<0 && w.tcf_fenced);
    init_control();memset(pool,0x55,sizeof(pool));
    assert(zx279133_tcf_start_locked(&e,true)==1 && w.tcf_enabled && e.tcf.enabled);
    assert(!pool[0]&&!pool[LEN-1]&& !w.lock && !e.np_ind_lock);
    assert(!zx279133_tcf_layout_locked(&e));
    e.tcf.busy[25]=true;
    assert(zx279133_tcf_start_locked(&e,true)<0);
    e.tcf.busy[25]=false;ram0[80]=3;
    assert(zx279133_tcf_start_locked(&e,true)<0);
    assert(w.tcf_fenced);init_control();assert(zx279133_tcf_start_locked(&e,true)==1);occupied=190;
    assert(zx279133_tcf_start_locked(&e,true)<0);
    assert(w.tcf_fenced);init_control();assert(zx279133_tcf_start_locked(&e,true)==1);
    enter_ser();w.ports[1].enabled=true;
    assert(zx279133_tcf_ser_locked(&e)<0 && !resets);
    w.ports[1].enabled=false;tx_ready=1;
    assert(zx279133_tcf_ser_locked(&e)<0 && !resets);
    tx_ready=3;occupied=25;
    assert(zx279133_tcf_ser_locked(&e)<0 && !resets);
    occupied=-1;WORD(0x24188)^=256;
    assert(zx279133_tcf_ser_locked(&e)<0 && !resets);
    WORD(0x24188)^=256;
    w.shared_irq_users=1;
    assert(zx279133_tcf_ser_locked(&e)<0 && !resets);
    w.shared_irq_users=0;reset_fail=1;
    assert(zx279133_tcf_ser_locked(&e)==-EIO && resets==2);
    assert(w.ports[0].needs_tx_reset && w.ports[1].needs_tx_reset && w.ports[0].ser_held);
    assert(w.tcf_fenced);
    init_control();assert(zx279133_tcf_start_locked(&e,true)==1);enter_ser();stuck_ser=1;
    assert(zx279133_tcf_ser_locked(&e)==-EIO && w.tcf_fenced && w.ports[0].ser_held);
    init_control();assert(zx279133_tcf_start_locked(&e,true)==1);enter_ser();
    assert(!zx279133_tcf_ser_locked(&e)&&resets==2);
    assert(!w.ports[0].needs_tx_reset && !w.ports[1].needs_tx_reset);
    assert(!w.ports[0].ser_held && !w.ports[1].ser_held);
    assert(!w.lock && !e.np_ind_lock && (WORD(GATE)&64));
    puts("PASS: TCF cold, EXT fallback, drain, readback and paired SER");
}
'''
class ControllerTests(unittest.TestCase):
    def test_cold_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            build_sources(d)
            src=(d/'zx279133-woe.c').read_text()
            regs=(HERE/'tcf_registers.c').read_text()
            regs=regs[:regs.index('static void compare(')]
            regs=regs.replace('W+0x5000','W+0x5100').replace('static u32 readl(void *p)\n{',
                  'static int occupied;static int reads_total;\nstatic u32 readl(void *p)\n{\n reads_total++;')
            regs=regs.replace('0x12340000U | (500U+command_qid)','(u32)(occupied==(int)command_qid)')
            self.assertIn('occupied==(int)command_qid',regs)
            decl='#define ZX279133_WIFI_MAX_STA_SLOTS 148U\nstruct zx133_tcf_owner { u8 qid; };\n'
            decl+=body((H/'zx279133-tcf-queue.h').read_text(),'struct zx133_tcf_book {','};')
            funcs=''.join(body(src,s+'(') for s in [
               'static int zx133_tcf_verify_layout','static bool zx133_tcf_ser_clear','static int zx133_tcf_empty',
               'static bool zx133_tcf_owners_empty','int zx279133_tcf_start_locked',
               'int zx279133_tcf_layout_locked','int zx279133_tcf_ser_locked'])
            unit=d/'control.c'
            unit.write_text(regs+decl+SHIM+funcs+CASES)
            subprocess.run(['cc','-Wall','-Wextra','-Werror','-Wno-unused-function','-std=gnu11','-O2',
                            '-I',H,unit,'-o',d/'ctrl'],check=True)
            subprocess.run([d/'ctrl'],check=True,timeout=8)
if __name__=='__main__':unittest.main()
