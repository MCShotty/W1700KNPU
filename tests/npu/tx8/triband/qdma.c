/* SPDX-License-Identifier: GPL-2.0-only */
/* Linux services and QDMA registers for the selected TX8 accounting code. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#define BIT(n) (1U << (n))
#define GENMASK(h,l) ((UINT32_MAX << (l)) & (UINT32_MAX >> (31 - (h))))
#define FIELD_GET(m,x) (((x) & (m)) >> __builtin_ctz(m))
#define FIELD_PREP(m,x) (((u32)(x) << __builtin_ctz(m)) & (m))
#define ARRAY_SIZE(a) (sizeof(a)/sizeof(*(a)))
#define READ_ONCE(x) (x)
#define rcu_access_pointer(x) (x)
#define module_param(...)
#define MODULE_PARM_DESC(...)
#define MODULE_INFO(...)
#define AIROHA_MAX_NUM_QDMA 2
#define AIROHA_FOE_IB1_BIND_STATE GENMASK(29,28)
#define AIROHA_FOE_IB1_BIND_PACKET_TYPE GENMASK(27,25)
#define AIROHA_FOE_IB2_PORT_AG GENMASK(23,13)
#define AIROHA_FOE_IB2_PSE_PORT GENMASK(8,5)
enum {AIROHA_FOE_STATE_BIND=2, FE_PSE_PORT_CDM4=7, FLOW_TYPE_L4=0, FLOW_TYPE_L2=1};
enum {PPE_PKT_TYPE_IPV4_HNAPT=0, PPE_PKT_TYPE_IPV4_ROUTE=1,
      PPE_PKT_TYPE_IPV6_ROUTE_3T=4, PPE_PKT_TYPE_IPV6_ROUTE_5T=5};
struct airoha_foe_entry {
    u32 ib1;
    union { struct {u32 tuple[3],ib2;} ipv4; struct {u32 tuple[10],ib2;} ipv6; };
};
struct airoha_foe_stats64 {u64 bytes,packets;};
struct airoha_qdma {
    bool regs,blocked,parked,timeout,rollover;
    u32 cfg,cmd,selects;
    u64 value[2][63];
};
struct airoha_eth {struct airoha_qdma qdma[2]; bool npu;};
struct airoha_ppe {struct airoha_eth *eth; struct tx8_accounting *tx8;};
struct airoha_flow_table_entry {
    struct airoha_foe_stats64 stats;
    u32 hash,type;
    u8 tx8_port,tx8_group;
};
struct flow_cls_offload {struct {u64 pkts,bytes;} stats;};
static bool held,matches=true;
static struct airoha_foe_entry live;
#define spin_lock_bh(p) do {assert(!held);held=true;} while(0)
#define spin_unlock_bh(p) do {assert(held);held=false;} while(0)
#define lockdep_assert_held(p) assert(held)
#define airoha_ppe_foe_get_entry_locked(ppe,hash) (&live)
#define airoha_ppe_foe_compare_entry(e,hwe) (matches)
static u32 airoha_qdma_rr(struct airoha_qdma *q,u32 reg)
{
    assert(held && q->regs && !q->blocked && !q->parked);
    if (reg==0x800) return q->cfg;
    if (reg==0x804) return q->timeout ? 0 : BIT(30);
    u64 *v=&q->value[q->cmd>>16][q->cmd & 63];
    if (reg==0x808) {
        if (q->rollover) { *v+=5; q->rollover=false; }
        return (u32)*v;
    }
    assert(reg==0x80c);
    return *v>>32;
}
static void airoha_qdma_wr(struct airoha_qdma *q,u32 reg,u32 cmd)
{
    assert(held && reg==0x804 && (q->cfg & 1) && !(cmd & ~(BIT(16)|63)));
    assert((cmd&63) && (cmd&63)!=31 && (cmd&63)!=63);
    q->cmd=cmd; q->selects++;
}
#define airoha_qdma_set(q,r,b) do {assert((r)==0x800 && (b)==1);(q)->cfg|=(b);} while(0)
#define airoha_qdma_clear(q,r,b) do {assert((r)==0x800 && (b)==1);(q)->cfg&=~(b);} while(0)
#define read_poll_timeout_atomic(fn,v,cond,delay,us,sleep,q,r) \
    ({ assert((delay)==1 && (us)==20); (v)=fn(q,r); !(cond); })
#include "accounting.inc"

static struct airoha_foe_entry rule(unsigned type,unsigned port)
{
    struct airoha_foe_entry h={.ib1=BIT(29) | (type<<25)};
    u32 *ib2=tx8_ib2(&h);
    if (ib2) *ib2=0xA5001205 | (31u<<13) | (port<<5);
    return h;
}
int main(void)
{
    struct airoha_eth eth={.npu=true};
    struct airoha_qdma *lan=&eth.qdma[0],*wan=&eth.qdma[1];
    struct tx8_accounting ac={};
    struct airoha_ppe p={.eth=&eth};
    struct airoha_flow_table_entry e={.tx8_port=1,.hash=23};
    struct airoha_foe_stats64 v;
    struct flow_cls_offload f={};
    assert(!tx8_ppe_counters);
    tx8_start(&p);
    lan->regs=wan->regs=true;
    lan->cfg=0x100; wan->cfg=2;
    p.tx8=&ac; tx8_start(&p);
    assert(ac.enabled[0] && !ac.enabled[1] && lan->cfg==0x101 && wan->cfg==2);
    tx8_stop(&p); assert(lan->cfg==0x100 && wan->cfg==2);
    wan->cfg=0; tx8_start(&p);
    assert(ac.enabled[0] && ac.enabled[1]);
    spin_lock_bh(NULL);
    for(unsigned i=0;i<5;i++){
        live=rule(i==0 ? 3 : 0,i==1 ? 7 : 1);
        e.type=i==2 ? FLOW_TYPE_L2 : FLOW_TYPE_L4;
        e.tx8_port=i==3 ? 0 : 1;
        if (i==4) live.ipv4.ib2|=BIT(19);
        tx8_claim(&p,&e,&live,e.hash);
        assert(!e.tx8_group && !lan->selects);
    }
    lan->value[0][1]=UINT32_MAX-2;
    lan->value[1][1]=0x100000002ULL;
    live=rule(0,1);
    u32 old=live.ipv4.ib2;
    tx8_claim(&p,&e,&live,e.hash);
    assert(e.tx8_group==1 && !(~TX8_G0_MASK & (old^live.ipv4.ib2)));
    assert(tx8_sample(&p,23,&live,0,&v) && !v.packets && !v.bytes);
    assert(!tx8_sample(&p,24,&live,0,&v) && !tx8_sample(&p,23,&live,2,&v));
    live.ib1=0; assert(!tx8_sample(&p,23,&live,0,&v)); live.ib1=BIT(29);
    lan->rollover=true; lan->value[1][1]+=7;
    assert(tx8_sample(&p,23,&live,0,&v) && v.bytes==5 && v.packets==7);
    lan->value[0][1]+=0x100000000ULL;
    assert(tx8_sample(&p,23,&live,0,&v) && v.bytes==0x100000005ULL);
    spin_unlock_bh(NULL);
    matches=false; tx8_flow_delta(&p,&e,&f); assert(!f.stats.pkts);
    matches=true; tx8_flow_delta(&p,&e,&f); tx8_flow_delta(&p,&e,&f);
    assert(f.stats.bytes==0x100000005ULL && f.stats.pkts==7);
    lan->value[1][1]++; lan->value[0][1]+=82;
    tx8_flow_delta(&p,&e,&f);
    assert(f.stats.pkts==8 && f.stats.bytes==0x100000057ULL);
    spin_lock_bh(NULL);
    tx8_release(&p,&e,false);
    live=rule(5,1); e.hash=44;
    tx8_claim(&p,&e,&live,e.hash);
    assert(e.tx8_group==1 && !e.stats.bytes && FIELD_GET(TX8_G0_MASK,live.ipv6.ib2)==1);
    assert(tx8_sample(&p,44,&live,0,&v) && !v.packets && !v.bytes);
    lan->value[1][1]=0;
    assert(!tx8_sample(&p,44,&live,0,&v) && ac.invalid==1);
    tx8_release(&p,&e,false); assert(ac.group[1].retired);
    live=rule(1,2); tx8_claim(&p,&e,&live,e.hash);
    assert(e.tx8_group==2); tx8_release(&p,&e,true);
    assert(ac.group[2].retired);
    live=rule(0,2); e.tx8_port=2;
    eth.npu=false; tx8_claim(&p,&e,&live,e.hash); eth.npu=true;
    wan->blocked=true; tx8_claim(&p,&e,&live,e.hash); wan->blocked=false;
    wan->parked=true; tx8_claim(&p,&e,&live,e.hash); wan->parked=false;
    assert(!wan->selects && !e.tx8_group);
    wan->timeout=true; tx8_claim(&p,&e,&live,e.hash); wan->timeout=false;
    tx8_claim(&p,&e,&live,e.hash);
    assert(!e.tx8_group && wan->selects==1 && !ac.enabled[1] && ac.timeouts==1);
    spin_unlock_bh(NULL);
    tx8_stop(&p); assert(!wan->cfg && lan->cfg==0x100);
    ac=(struct tx8_accounting){};
    tx8_start(&p); spin_lock_bh(NULL);
    u64 used=0;
    for (unsigned i=0;i<62;i++){
        e=(struct airoha_flow_table_entry){.tx8_port=1+(i&1),.hash=1000+i};
        live=rule(i&1 ? 4 : 0,1);
        tx8_claim(&p,&e,&live,e.hash);
        if(i==61){assert(!e.tx8_group && ac.full==1);break;}
        assert(e.tx8_group && !(used & (1ULL<<e.tx8_group)));
        used |= 1ULL<<e.tx8_group;
        assert(ac.group[e.tx8_group].bank==(i&1));
    }
    assert(used==0x7FFFFFFF7FFFFFFEULL);
    spin_unlock_bh(NULL);
    tx8_stop(&p);
    printf("{\"groups\":%d,\"overflow_skips\":%u,\"counter_rollover\":true,"
           "\"reuse\":true,\"debugfs_preserved_tc_delta\":true,\"reset_retired\":true,"
           "\"timeout_disabled_bank\":true}\n",__builtin_popcountll(used),ac.full);
}
