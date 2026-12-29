/* SPDX-License-Identifier: GPL-2.0-only */
/* Linux services and QDMA registers for the selected TX8 accounting code. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#define min(a,b) ((a)<(b)?(a):(b))
#define static_assert _Static_assert
#define AIROHA_FOE_ACNT_GRP3 GENMASK(15,9)
#define AIROHA_FOE_SHAPER_ID GENMASK(23,16)
#define AIROHA_FOE_ACTDP GENMASK(31,24)
#define AIROHA_FOE_DPI BIT(7)
#define AIROHA_FOE_TUNNEL BIT(6)
#define AIROHA_FOE_TUNNEL_ID GENMASK(5,0)
#define BIT_ULL(n) (1ULL<<(n))
#define __ffs64(v) __builtin_ctzll(v)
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
#define AIROHA_FOE_IB1_BIND_UDP BIT(30)
#define AIROHA_FOE_IB1_BIND_STATE GENMASK(29,28)
#define AIROHA_FOE_IB1_BIND_PACKET_TYPE GENMASK(27,25)
#define AIROHA_FOE_IB2_PORT_AG GENMASK(23,13)
#define AIROHA_FOE_IB2_MULTICAST BIT(11)
#define AIROHA_FOE_IB2_PSE_PORT GENMASK(8,5)
enum {AIROHA_FOE_STATE_BIND=2, FE_PSE_PORT_CDM4=7, FLOW_TYPE_L4=0, FLOW_TYPE_L2=1};
enum {PPE_PKT_TYPE_IPV4_HNAPT=0, PPE_PKT_TYPE_IPV4_ROUTE=1,
      PPE_PKT_TYPE_IPV6_ROUTE_3T=4, PPE_PKT_TYPE_IPV6_ROUTE_5T=5};
struct airoha_foe_entry {
    union {
        struct {
            u32 ib1;
            union {
                struct {u32 tuple[3],ib2,translated[3],rsv[2],data; struct {u32 addr[5],meter;} l2;} ipv4;
                struct {u32 tuple[9],data,ib2,l2[4],meter;} ipv6;
            };
        };
        u8 data[80];
    };
};
struct airoha_foe_stats64 {u64 bytes,packets;};
struct airoha_qdma {
    bool regs,blocked,parked,timeout,rollover;
    u32 cfg,cmd,selects,fail_at,flip_at;
    u32 race_at,race_id;
    u32 g2_reads[127];
    u64 value[3][2][127];
};
struct airoha_eth {struct airoha_qdma qdma[2]; bool npu;};
struct airoha_ppe {struct airoha_eth *eth; struct tx8_accounting *tx8;};
struct airoha_flow_table_entry {
    struct airoha_foe_stats64 stats;
    u32 hash,type;
    u8 tx8_port,tx8_group,tx8_banks;
    u64 tx8_binding;
    u32 tx8_generation;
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
    if (reg==0x804) return q->timeout || q->selects==q->fail_at ? 0 : BIT(30);
    u64 *v=&q->value[q->cmd>>17][(q->cmd>>16)&1][q->cmd & 127];
    if (reg==0x808) {
        if (q->rollover) { *v+=5; q->rollover=false; }
        return (u32)*v;
    }
    assert(reg==0x80c);
    return *v>>32;
}
static void airoha_qdma_wr(struct airoha_qdma *q,u32 reg,u32 cmd)
{
    unsigned family=cmd>>17, id=cmd&127;
    assert(held && reg==0x804 && !(cmd & ~(BIT(18)|BIT(17)|BIT(16)|127)));
    assert(family<=2 && id && id<(family==2 ? 127 : family==1 ? 31 : 63));
    assert(family || id!=31);
    assert((q->cfg & BIT(31)) && !(q->cfg & BIT(family)));
    q->cmd=cmd; q->selects++;
    if (family==2) q->g2_reads[id]++;
    if (q->selects==q->race_at) {
        q->value[0][0][q->race_id]+=128;
        q->value[0][1][q->race_id]++;
    }
    if(q->flip_at==q->selects) q->cfg^=BIT(1);
}
#define airoha_qdma_set(q,r,b) do {assert((r)==0x800 && (b)==BIT(31));(q)->cfg|=(b);} while(0)
#define airoha_qdma_clear(q,r,b) do {assert((r)==0x800 && (b)==BIT(31));(q)->cfg&=~(b);} while(0)
#define read_poll_timeout_atomic(fn,v,cond,delay,us,sleep,q,r) \
    ({ assert((delay)==1 && (us)==20); (v)=fn(q,r); !(cond); })
#include "accounting.inc"

static struct airoha_foe_entry rule(unsigned type,unsigned port)
{
    struct airoha_foe_entry h={.ib1=BIT(29) | (type<<25)};
    u32 *ib2=tx8_ib2(&h);
    if (ib2) {
        *ib2=0xA5001205 | (31u<<13) | (port<<5);
        if (type<4) h.ipv4.data=0x7f0000;
        else h.ipv6.data=0x7f0000;
    }
    return h;
}
void check_g2(void);
void check_direct(void);
int main(void)
{
    struct airoha_eth eth={.npu=true};
    struct airoha_qdma *lan=&eth.qdma[0],*wan=&eth.qdma[1];
    struct tx8_accounting ac={};
    struct airoha_ppe p={.eth=&eth};
    struct airoha_flow_table_entry e={.tx8_port=1,.hash=23};
    struct airoha_foe_stats64 v;
    struct flow_cls_offload f={};
    assert(!tx8_ppe_counters && !tx8_wifi_counters && !tx8_cdm4_probes);
    tx8_start(&p);
    lan->regs=wan->regs=true;
    lan->cfg=0x100; wan->cfg=2;
    p.tx8=&ac; tx8_start(&p);
    assert(ac.enabled[0]==3 && ac.enabled[1]==1);
    assert(lan->cfg==0x80000100U && wan->cfg==0x80000002U);
    tx8_stop(&p); assert(lan->cfg==0x100 && wan->cfg==2);
    wan->cfg=0; tx8_start(&p); e.tx8_generation=ac.generation;
    assert(ac.enabled[0] && ac.enabled[1]);
    spin_lock_bh(NULL);
    for(unsigned i=0;i<5;i++){
        live=rule(i==0 ? 3 : 0,i==1 ? 7 : 1);
        e.type=i==2 ? FLOW_TYPE_L2 : FLOW_TYPE_L4;
        e.tx8_port=i==3 ? 0 : 1;
        if (i==4) live.ipv4.ib2|=BIT(19);
        tx8_claim(&p,&e,&live,e.hash,false);
        assert(!e.tx8_group && !lan->selects);
    }
    lan->value[0][0][1]=UINT32_MAX-2;
    lan->value[0][1][1]=0x100000002ULL;
    live=rule(0,1);
    u32 old=live.ipv4.ib2;
    tx8_claim(&p,&e,&live,e.hash,false);
    assert(e.tx8_group==1 && !(~AIROHA_FOE_IB2_PORT_AG & (old^live.ipv4.ib2)));
    assert(tx8_sample(&p,23,&live,NULL,&v,NULL) && !v.packets && !v.bytes);
    assert(!tx8_sample(&p,24,&live,NULL,&v,NULL) && !tx8_sample(&p,23,&live,&(struct airoha_flow_table_entry){.tx8_group=2},&v,NULL));
    live.ib1=0; assert(!tx8_sample(&p,23,&live,NULL,&v,NULL)); live.ib1=BIT(29);
    lan->rollover=true; lan->value[0][1][1]+=7;
    assert(tx8_sample(&p,23,&live,NULL,&v,NULL) && v.bytes==5 && v.packets==7);
    lan->value[0][0][1]+=0x100000000ULL;
    assert(tx8_sample(&p,23,&live,NULL,&v,NULL) && v.bytes==0x100000005ULL);
    spin_unlock_bh(NULL);
    matches=false; tx8_flow_delta(&p,&e,&f); assert(!f.stats.pkts);
    matches=true; tx8_flow_delta(&p,&e,&f); tx8_flow_delta(&p,&e,&f);
    assert(f.stats.bytes==0x100000005ULL && f.stats.pkts==7);
    lan->value[0][1][1]++; lan->value[0][0][1]+=82;
    tx8_flow_delta(&p,&e,&f);
    assert(f.stats.pkts==8 && f.stats.bytes==0x100000057ULL);
    spin_lock_bh(NULL);
    tx8_release(&p,&e,false);
    live=rule(5,1); e.hash=44;
    tx8_claim(&p,&e,&live,e.hash,false);
    assert(e.tx8_group==1 && !e.stats.bytes && FIELD_GET(TX8_G0_MASK,live.ipv6.ib2)==1);
    assert(tx8_sample(&p,44,&live,NULL,&v,NULL) && !v.packets && !v.bytes);
    lan->value[0][1][1]=0;
    assert(!tx8_sample(&p,44,&live,NULL,&v,NULL) && ac.invalid==1);
    tx8_release(&p,&e,false); assert(ac.group[0][1].retired);
    live=rule(1,2); tx8_claim(&p,&e,&live,e.hash,false);
    assert(e.tx8_group==2); tx8_release(&p,&e,true);
    assert(ac.group[0][2].retired);
    live=rule(0,2); e.tx8_port=2;
    eth.npu=false; tx8_claim(&p,&e,&live,e.hash,false); eth.npu=true;
    wan->blocked=true; tx8_claim(&p,&e,&live,e.hash,false); wan->blocked=false;
    wan->parked=true; tx8_claim(&p,&e,&live,e.hash,false); wan->parked=false;
    assert(!wan->selects && !e.tx8_group);
    wan->timeout=true; tx8_claim(&p,&e,&live,e.hash,false); wan->timeout=false;
    tx8_claim(&p,&e,&live,e.hash,false);
    assert(!e.tx8_group && wan->selects==1 && !ac.enabled[1] && ac.timeouts==1);
    spin_unlock_bh(NULL);
    tx8_stop(&p); assert(!wan->cfg && lan->cfg==0x100);
    ac=(struct tx8_accounting){};
    tx8_start(&p); spin_lock_bh(NULL);
    /* Same IDs on separate banks, with different hashes and traffic.
     * Exercise both G0 and G1 for Wi-Fi ingress, with ordinary wired
     * entries sharing the pools. Never treat a pair of fields as a key.
     */
    struct airoha_flow_table_entry owner[2][91]={};
    struct airoha_foe_entry rows[2][91];
    struct airoha_tx8_report report={};
    bool used[2][TX8_Q_KEYS]={};
    unsigned wifi_in=0;
    e=(struct airoha_flow_table_entry){.tx8_port=2,.hash=88};
    live=rule(5,2);
    tx8_claim(&p,&e,&live,e.hash,true);
    assert(!e.tx8_group);
    e.tx8_port=0; live=rule(0,7);
    tx8_claim(&p,&e,&live,e.hash,false);
    assert(!e.tx8_group);
    tx8_cdm4_probes=2;
    assert(!tx8_probe_limit());
    tx8_wifi_counters=true;
    tx8_cdm4_probes=0;
    tx8_claim(&p,&e,&live,e.hash,false);
    assert(!e.tx8_group && !ac.paired && !ac.probe_full);
    tx8_cdm4_probes=1;
    tx8_claim(&p,&e,&live,e.hash,true);
    assert(!e.tx8_group);
    live.ipv4.ib2|=BIT(11);
    tx8_claim(&p,&e,&live,e.hash,false);
    assert(!e.tx8_group);
    for (unsigned i=0;i<2048;i++) {
        u8 key=tx8_key(i<<13);
        if (key) assert(tx8_tag(key)==(i<<13) && tx8_key_valid(key));
    }
    for(unsigned b=0;b<2;b++){
        for(unsigned i=0;i<92;i++){
            bool wifi=(i%2==0 || i==61);
            e=(struct airoha_flow_table_entry){.tx8_port=1+b,.hash=1000+100*b+i};
            live=rule(i&1 ? 4 : 0,1+b);
            u32 before=*tx8_ib2(&live);
            tx8_claim(&p,&e,&live,e.hash,wifi);
            if(i==91){
                assert(!e.tx8_group && *tx8_ib2(&live)==before && ac.full==b+1);
                break;
            }
            unsigned key=e.tx8_group, id=key&63, fam=key>>6;
            assert(key && !used[b][key] && e.tx8_banks==BIT(b));
            assert(!((*tx8_ib2(&live)^before) & ~AIROHA_FOE_IB2_PORT_AG));
            assert(tx8_key(*tx8_ib2(&live))==key && fam==(i>=61));
            if(fam) assert(FIELD_GET(TX8_G0_MASK,*tx8_ib2(&live))==63 && id<31);
            else assert(FIELD_GET(TX8_G1_MASK,*tx8_ib2(&live))==31 && id!=31 && id<63);
            assert(tx8_sample(&p,e.hash,&live,NULL,&v,&report)==!wifi);
            assert(report.family==fam && report.id==id);
            assert(!strcmp(report.path,wifi ? "wifi-in" : "wired") && !report.probe);
            assert(!strcmp(report.bank,b ? "wan" : "lan"));
            wifi_in+=wifi;
            used[b][key]=true;
            rows[b][i]=live; owner[b][i]=e;
            eth.qdma[b].value[fam][0][id]+=100000ULL+e.hash;
            eth.qdma[b].value[fam][1][id]+=e.hash;
        }
    }
    spin_unlock_bh(NULL);
    for(unsigned b=0;b<2;b++) for(unsigned i=0;i<91;i++){
        e=owner[b][i]; live=rows[b][i];
        assert(owner[1-b][i].tx8_group==e.tx8_group);
        spin_lock_bh(NULL);
        assert(tx8_sample(&p,e.hash,&live,NULL,&v,&report) && v.packets==e.hash);
        assert(v.bytes==100000ULL+e.hash);
        assert(!tx8_sample(&p,e.hash,&live,&owner[1-b][i],&v,NULL));
        spin_unlock_bh(NULL);
        f=(struct flow_cls_offload){};
        tx8_flow_delta(&p,&e,&f); tx8_flow_delta(&p,&e,&f);
        assert(f.stats.pkts==e.hash && f.stats.bytes==100000ULL+e.hash);
    }
    /* Force a G1 paired claim. Occupying even one side blocks it. */
    spin_lock_bh(NULL);
    tx8_release(&p,&owner[0][61],false);
    e=(struct airoha_flow_table_entry){.hash=3300};
    live=rule(5,7);
    old=live.ipv6.ib2;
    tx8_claim(&p,&e,&live,e.hash,false);
    assert(!e.tx8_group && old==live.ipv6.ib2 && ac.full==3);
    tx8_release(&p,&owner[1][61],false);
    tx8_claim(&p,&e,&live,e.hash,false);
    assert(e.tx8_group==65 && e.tx8_banks==3 && ac.paired==1);
    struct airoha_flow_table_entry blocked={.hash=789};
    struct airoha_foe_entry pending=rule(0,7);
    tx8_claim(&p,&blocked,&pending,789,false);
    assert(!blocked.tx8_group && ac.probe_full==1 && ac.paired==1);
    assert(!((live.ipv6.ib2^old) & ~AIROHA_FOE_IB2_PORT_AG));
    assert(!tx8_sample(&p,e.hash,&live,NULL,&v,&report) && report.probe);
    /* A hit on the same hash and group cannot transfer attribution to a
     * different tuple, BSS, station, transport or selected bank. */
    for (unsigned offset=4;offset<68;offset++){
        struct airoha_foe_entry other=live;
        other.data[offset]^=1;
        unsigned prev=lan->selects+wan->selects;
        assert(!tx8_sample(&p,e.hash,&other,NULL,&v,NULL));
        assert(prev==lan->selects+wan->selects);
    }
    live.ib1^=BIT(30);
    assert(!tx8_sample(&p,e.hash,&live,NULL,&v,NULL));
    live.ib1^=BIT(30);
    live.ib1^=12; /* hardware timestamp */
    assert(!strcmp(report.path,"wifi-out") && !strcmp(report.bank,"pending"));
    wan->value[1][0][1]+=216;
    assert(!tx8_sample(&p,e.hash,&live,NULL,&v,&report));
    wan->value[1][1][1]+=2;
    assert(tx8_sample(&p,e.hash,&live,NULL,&v,&report) && v.bytes==216 && v.packets==2);
    assert(!strcmp(report.bank,"wan") && report.probe);
    spin_unlock_bh(NULL);
    unsigned before=wan->selects;
    f=(struct flow_cls_offload){};
    tx8_flow_delta(&p,&e,&f);
    assert(!f.stats.pkts && !f.stats.bytes && before==wan->selects);
    spin_lock_bh(NULL);
    lan->value[1][0][1]+=80; lan->value[1][1][1]++;
    assert(!tx8_sample(&p,e.hash,&live,NULL,&v,&report) && ac.ambiguous==1);
    tx8_release(&p,&e,false);
    assert(!ac.paired && ac.group[0][65].retired && ac.group[1][65].retired);
    spin_unlock_bh(NULL);
    airoha_tx8_migrate(&p);
    assert(ac.migrated);
    spin_lock_bh(NULL);
    assert(!tx8_sample(&p,1000,&rows[0][0],NULL,&v,&report));
    spin_unlock_bh(NULL);
    tx8_stop(&p);
    /* Fill both banks with 91 paired probes and exercise the LAN side. */
    ac=(struct tx8_accounting){};
    tx8_start(&p);
    airoha_tx8_migrate(&p);
    assert(!ac.migrated && ac.generation==1);
    spin_lock_bh(NULL);
    e=(struct airoha_flow_table_entry){.hash=456};
    live=rule(0,7);
    tx8_claim(&p,&e,&live,e.hash,false);
    assert(!e.tx8_group);
    tx8_cdm4_probes=UINT32_MAX;
    assert(tx8_probe_limit()==91);
    for(unsigned i=0;i<=91;i++){
        e=(struct airoha_flow_table_entry){.hash=4000+i,.tx8_generation=ac.generation};
        live=rule(0,7);
        tx8_claim(&p,&e,&live,e.hash,false);
        if(i==91){assert(!e.tx8_group && ac.probe_full==1 && ac.paired==91 && !ac.full); break;}
        assert(e.tx8_group && e.tx8_banks==3);
        unsigned id=e.tx8_group&63,fam=e.tx8_group>>6;
        lan->value[fam][0][id]+=64;
        lan->value[fam][1][id]++;
        assert(tx8_sample(&p,e.hash,&live,NULL,&v,&report));
        assert(!strcmp(report.bank,"lan") && report.probe && v.bytes==64 && v.packets==1);
    }
    spin_unlock_bh(NULL);
    tx8_stop(&p);
    /* A failure on the second baseline must leave neither side claimed. */
    ac=(struct tx8_accounting){};
    tx8_start(&p); spin_lock_bh(NULL);
    e=(struct airoha_flow_table_entry){.hash=570};
    live=rule(0,7); old=live.ipv4.ib2;
    wan->timeout=true; tx8_claim(&p,&e,&live,e.hash,false); wan->timeout=false;
    assert(!ac.paired && !ac.group[0][1].banks && !ac.group[1][1].banks && !e.tx8_group);
    assert(old==live.ipv4.ib2 && ac.enabled[0] && !ac.enabled[1]);
    live=rule(0,1); e.tx8_port=1;
    tx8_claim(&p,&e,&live,e.hash,true);
    assert(e.tx8_group==1 && e.tx8_banks==1);
    spin_unlock_bh(NULL); tx8_stop(&p);
    check_g2();
    check_direct();
    printf("{\"g2_direct\":{\"usable_per_bank\":126,\"qualified_banks\":2,\"direct_ids\":252,"
           "\"regular_ids\":182,\"simultaneous\":434,\"release_and_reuse\":252,"
           "\"reference_tags\":[1,66,63,64,126],\"distinct_samples_per_tag\":2,"
           "\"alias_faults_rejected\":true,\"stale_owner_rejected\":true,"
           "\"stop_requires_requalification\":true},"
           "\"g2\":{\"per_bank\":62,\"combined_tags\":306,\"tc_excluded\":true,\"policy_controls\":16,\"conflict_retired\":true},"
           "\"per_bank\":91,\"single_bank_bindings\":182,\"wifi_ingress_in_mix\":%u,"
           "\"probe_quota_enforced\":true,\"paired_probe_bindings\":91,\"partial_claim_rolled_back\":true,"
           "\"ambiguous_retired\":true,\"probe_excluded_from_tc\":true,\"migration_closed\":true,"
           "\"counter_rollover\":true,\"reuse\":true,\"debugfs_preserved_tc_delta\":true,"
           "\"reset_retired\":true,\"timeout_disabled_bank\":true}\n",wifi_in);
}
#include "g2_cases.h"
#include "g2_direct_cases.h"
