/* SPDX-License-Identifier: GPL-2.0-only */
/* Compiled r6 driver extracts. Only radio state and kernel services are modeled. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <string.h>
typedef uint8_t u8;
typedef uint64_t u64;
static uint32_t jiffies;
#define HZ 250
#define DIV_ROUND_UP(n,d) (((n)+(d)-1)/(d))
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
#define msecs_to_jiffies(n) (((n)+3U)/4U)
#define MT7996_NPU_TX_RING_SIZE 1024
#define MT7996_TOKEN_SIZE 16384
#define MT_TXQ_FREE_THR 32
enum {IEEE80211_AC_VO,IEEE80211_AC_VI,IEEE80211_AC_BE,IEEE80211_AC_BK,IEEE80211_NUM_ACS};
#define atomic64_read(a) (*(a))
#define mt76_queue_is_npu_tx(q) ((q)->npu)
typedef uint32_t u32;
typedef uint32_t __le32;
typedef uint64_t atomic64_t;
#define GENMASK(h,l) ((~0U<<(l))&(~0U>>(31-(h))))
#define cmpxchg(a,o,n) __sync_val_compare_and_swap(a,o,n)
#define le32_to_cpu(a) (a)
#define le32_get_bits(a,b) FIELD_GET(b,a)
#define mt76_tx_skb_cb(s) (&(s)->cb)
struct mt76_tx_cb { u32 tx8_air, wcid, pktid; };
#define rcu_access_pointer(x) (x)
#define atomic_read(x) (*(x))
#define IEEE80211_EML_CAP_EMLMR_SUPPORT 128
#define IEEE80211_QOS_CTL_TID_MASK 15
#define IEEE80211_KEY_FLAG_PAIRWISE 1
#define IEEE80211_TX_CTL_HW_80211_ENCAP BIT(0)
#define IEEE80211_TX_CTL_TX_OFFCHAN BIT(1)
#define IEEE80211_TX_CTL_INJECTED BIT(2)
#define IEEE80211_TX_CTL_NO_ACK BIT(3)
#define IEEE80211_TX_CTRL_PORT_CTRL_PROTO BIT(4)
#define IEEE80211_TX_CTRL_PS_RESPONSE BIT(5)
#define IEEE80211_MLD_CAP_OP_MAX_SIMUL_LINKS 15
#define MT76_RESET 1
#define MT_BAND0 0
#define noinline __attribute__((noinline))
#ifndef __always_inline
#define __always_inline inline __attribute__((__always_inline__))
#endif
#define U32_MAX UINT32_MAX
#define MT76_STATE_RUNNING 0
#define ETH_HLEN 14
#define ETH_P_PAE 0x888e
#define cpu_to_be16(x) (x)
#define FIELD_GET(x,y) (((x)&(y))>>__builtin_ctz(x))
#define skb_headlen(s) ((s)->headlen)
#define ether_addr_equal(a,b) (!memcmp(a,b,6))
#define IEEE80211_SKB_CB(s) (&(s)->info)
struct ieee80211_key_conf { int link_id,keyidx,flags; };
struct ieee80211_tx_info { struct { struct ieee80211_vif *vif; struct ieee80211_key_conf *hw_key;
                                   unsigned flags; } control; unsigned flags; };
struct sk_buff { unsigned priority,protocol,headlen; unsigned char data[14]; struct ieee80211_tx_info info; struct mt76_tx_cb cb; };
struct mt76_dev;
struct mt76_queue { struct mt76_dev *dev; int ndesc,queued; bool npu,stopped,blocked; };
struct mt76_phy { bool offchannel; unsigned state; u8 band_idx; struct mt76_queue *q_tx[4]; };
typedef uint16_t u16;
#define BIT(x) (1u<<(x))
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define atomic64_inc(a) (++*(a))
#define test_bit(n,p) (*(p)&BIT(n))
#define __ffs(x) __builtin_ctz(x)
#define hweight16(x) __builtin_popcount((uint16_t)(x))
#define container_of(p,t,f) ((t *)((char *)(p)-offsetof(t,f)))
#define for_each_set_bit(i,p,n) for((i)=0; (i)<(n); (i)++) if((*(p))&BIT(i))
#define mt7996_sta_link_protected(d,m,i) ((m)->link[i])
#define mt7996_sta_link(m,i) ((m)->link[i])
#define mt7996_vif_link(d,v,i) ((v)->link[i])
#define link_sta_dereference_protected(s,i) ((s)->link[i])
#define rcu_dereference(x) (x)
#define __mt76_wcid_ptr(m,i) ((m)->wcid[i])
#define cpu_to_le16(x) (x)
#define mt7996_hw_dev(hw) ((hw)->dev)
#define mutex_lock(m) (++locks)
#define mutex_unlock(m) (--locks)
#define WPA_GET_LE16(b) ((b)[0] | (b)[1]<<8)
enum {MT_WCID_FLAG_PS, IEEE80211_MLD_MAX_NUM_LINKS=15,
      IEEE80211_LINK_UNSPECIFIED=15, MT7996_MAX_RADIOS=3,
      IEEE80211_EML_CAP_EMLSR_SUPP=1, IEEE80211_EML_CAP_EML_PADDING_DELAY=14,
      IEEE80211_EML_CAP_EML_TRANSITION_DELAY=112, IEEE80211_EML_CAP_TRANSITION_TIMEOUT=0x7800,
      IEEE80211_EML_CTRL_EMLSR_MODE=1, IEEE80211_EML_CTRL_EMLMR_MODE=2,
      NL80211_IFTYPE_AP=3, CONN_STATE_PORT_SECURE=2};
struct mt76_wcid { unsigned link_valid,link_id,phy_idx,idx,flags,sta,hw_key_idx; };
struct mt76_dev { bool tx8_dual; struct {atomic64_t submitted,txfree;} tx8_band[3]; struct mt76_phy *phys[3]; struct mt76_wcid *wcid[128]; };
#include "txs.inc"
struct mt7996_dev { struct mt76_dev mt76; struct { u64 survey; } tx8_hw[3];
                    atomic64_t tx8_ppe_preferred,tx8_ppe_alternate; atomic64_t tx8_latency_veto,tx8_latency_load,tx8_latency_blocked,tx8_latency_restore,tx8_latency_fade;
                    struct mt7996_tx8_probe tx8_probe[3]; int tx8_mlo_ps,tx8_mlo_primary,tx8_mlo_secondary;
                    int tx8_emlsr_updates,tx8_emlsr_errors,tx8_third_blocked; };
struct ieee80211_hw { struct mt7996_dev *dev; };
struct mt76_vif_link { u8 band_idx; };
struct mt7996_vif_link { struct mt76_vif_link mt76; };
struct mt7996_vif { u16 quiet_links,attlm_links,attlm_stop_links; int tx8_changing; struct { struct mt76_vif_link *link[15]; } mt76; };
struct ieee80211_bss_conf { bool enable_beacon,csa_active; unsigned link_id; };
struct ieee80211_vif { u16 valid_links,active_links,dormant_links,suspended_links; int type;
                       struct ieee80211_bss_conf *link_conf[15];
                       struct mt7996_vif *drv_priv; struct mt7996_vif_link *link[15]; };
struct mt7996_sta_link { struct mt76_wcid wcid; struct mt7996_sta *sta; bool connected; u64 tx8_signal; };
struct mt7996_sta { bool tx8_peer_changing,tx8_key_error; u16 tx_released_links; u8 fw_mld_link_id, fw_sec_link_id, eml_bands;
                    struct { bool valid; u16 downlink[8]; } neg_ttlm; u64 tx8_burst[8]; u8 deflink_id,seclink_id,conn_state,tx8_last_link; u16 tx8_emlsr_links,peer_mld_links,tx8_setup_links; u32 tx8_pair,tx8_air_gate;
                    struct mt7996_vif *vif; struct mt7996_sta_link *link[15]; };
struct ieee80211_link_sta { u16 w1700k_nstr,w1700k_peer_cap; u8 link_id; struct ieee80211_sta *sta; };
struct ieee80211_sta { u16 valid_links,eml_cap; bool mlo,wme; u8 addr[6]; struct mt7996_sta *drv_priv;
                       struct ieee80211_link_sta *link[15]; };
struct ieee80211_txq { struct ieee80211_vif *vif; struct ieee80211_sta *sta; u8 tid,ac; };
struct ieee80211_eml_params { u8 control,link_id; u16 link_bitmap; };
struct sta_rec_eht_mld { u8 str_cap[3]; u16 eml_cap; };
struct mld_link_info { u8 nstr_bitmap_len, nstr_bitmap[2]; };
static int locks, fail, sent;
static bool tx8_ppe_mlo=true;
static u8 tx8_tid_secondary=0xaa,tx8_third_tids,tx8_latency_tids=0xf9;
static struct mt76_phy phys[3];
static struct mt76_queue rings[2];
static int mt7996_mcu_set_emlsr_mode(struct mt7996_dev *,struct ieee80211_vif *,
                                     struct ieee80211_sta *,struct ieee80211_eml_params *);
static struct ieee80211_sta sta;
static struct ieee80211_sta *wcid_to_sta(struct mt76_wcid *w)
{
    return w->sta ? &sta : NULL;
}
#include "mlo.inc"
static int mt7996_mcu_set_emlsr_mode(struct mt7996_dev *d,struct ieee80211_vif *v,
                                     struct ieee80211_sta *s,struct ieee80211_eml_params *e)
{
    int bands=mt7996_tx8_emlsr_bands(d,v,s,e);
    assert(locks==1);
    if (bands<0) return bands;
    sent=bands;
    if (!fail) ((struct mt7996_sta *)s->drv_priv)->eml_bands=bands;
    return fail ? -EIO : 0;
}

/* Link 12 also exercises the second byte of the non-STR peer bitmap. */
static const u8 id[3]={7,2,12};
static struct mt7996_dev d;
static struct mt7996_vif mv;
static struct ieee80211_bss_conf conf[3];
static struct ieee80211_vif vif;
static struct mt7996_sta ms;
static struct mt7996_sta_link sl[3];
static struct mt7996_vif_link vl[3];
static struct ieee80211_link_sta peer[3];
static struct ieee80211_txq q={.vif=&vif,.sta=&sta};

static void setup(void)
{
    d.mt76.tx8_dual=true;
    memset(rings,0,sizeof(rings));
    memset(phys,0,sizeof(phys));
    memset(d.mt76.tx8_band,0,sizeof(d.mt76.tx8_band));
    ms=(struct mt7996_sta){ .deflink_id=id[1],.seclink_id=id[2],.conn_state=2,.vif=&mv };
    sta=(struct ieee80211_sta){.mlo=true,.wme=true,.eml_cap=0x181b,.drv_priv=&ms};
    vif=(struct ieee80211_vif){.type=NL80211_IFTYPE_AP,.drv_priv=&mv};
    for(int i=0;i<3;i++) {
        unsigned n=id[i];
        sl[i]=(struct mt7996_sta_link){.wcid={1,n,i,100+i,0,1,1},.sta=&ms,.connected=true};
        vl[i].mt76.band_idx=i;
        ms.link[n]=&sl[i]; sta.link[n]=&peer[i]; vif.link[n]=&vl[i];
        mv.mt76.link[n]=&vl[i].mt76;
        peer[i].sta=&sta; peer[i].link_id=n;
        phys[i].band_idx=i;
        struct mt76_queue *ring=&rings[!!i];
        *ring=(struct mt76_queue){.ndesc=1024,.npu=true,.dev=&d.mt76};
        for(int a=0;a<4;a++) phys[i].q_tx[a]=ring;
        phys[i].state=BIT(MT76_STATE_RUNNING); vif.link_conf[n]=&conf[i];
        conf[i]=(struct ieee80211_bss_conf){.enable_beacon=true,.link_id=n};
        d.mt76.phys[i]=&phys[i]; d.mt76.wcid[100+i]=&sl[i].wcid;
        sta.valid_links|=BIT(n);
    }
    ms.fw_mld_link_id=id[1]; ms.fw_sec_link_id=id[2];
    ms.tx8_pair=101|(102<<16);
    vif.active_links=vif.valid_links=sta.valid_links;
}

/* Return the three STR masks and the supported EML capability bits. */
void record(unsigned pairs, u8 *out)
{
    struct sta_rec_eht_mld eht={.str_cap={7,7,7}};
    setup();
    for(int i=0;i<3;i++) {
        unsigned mask=pairs&BIT(i)?BIT(id[(i+1)%3]):0;
        struct mld_link_info link={mask>255?2:1,{mask,mask>>8}};
        peer[i].w1700k_nstr=w1700k_nstr_mask(&link);
    }
    assert(mt7996_tx8_mld_caps(&d,&sta,&eht)==!!pairs);
    memcpy(out,eht.str_cap,3);
    out[3]=eht.eml_cap; out[4]=eht.eml_cap>>8;
}

static struct mt76_wcid *select_tid(unsigned tid)
{
    q.tid=tid;
    return mt7996_tx8_txq_select(&d.mt76,&q,&sl[1].wcid);
}

int exercise(void)
{
    struct ieee80211_hw hw={&d};
    struct ieee80211_eml_params e={1,id[1],BIT(id[1])|BIT(id[2])};
    int n=0;
    setup();
    for(int mask=0;mask<256;mask++) {
        tx8_tid_secondary=mask;
        for(int state=0;state<4;state++) {
            sl[1].wcid.flags=state&1; sl[2].wcid.flags=state>>1;
            for(int tid=0;tid<8;tid++) {
                int secondary=state==1 || (state!=2 && (mask&BIT(tid)));
                assert(select_tid(tid)==&sl[1+secondary].wcid);
                n++;
            }
        }
    }
    assert(d.tx8_mlo_ps==2048);
    /* Only one confirmed role: both IDs may still name the same
     * link. Exercise missing and duplicate high halves. */
    for (int duplicate=0;duplicate<2;duplicate++) {
        setup();
        tx8_tid_secondary=0xaa;
        ms.fw_sec_link_id=ms.fw_mld_link_id;
        ms.tx8_pair=101|(duplicate ? (101<<16) : 0);
        for(int tid=0;tid<8;tid++) assert(select_tid(tid)==&sl[1].wcid);
    }
    setup();
    tx8_tid_secondary=0xaa;
    assert(select_tid(16)==&sl[1].wcid);
    assert(mt7996_set_eml_op_mode(&hw,&vif,&sta,&e)==0 && sent==6);
    assert(ms.tx8_emlsr_links==e.link_bitmap);
    ms.tx8_last_link=id[2];
    for(int tid=0;tid<8;tid++) assert(select_tid(tid)==&sl[2].wcid);
    sl[2].wcid.flags=1;
    assert(select_tid(1)==&sl[1].wcid);
    sl[2].wcid.flags=0;
    e.control=0; e.link_bitmap=0; fail=1;
    assert(mt7996_set_eml_op_mode(&hw,&vif,&sta,&e)==-EIO);
    assert(ms.tx8_emlsr_links && ms.tx8_last_link==id[2]);
    fail=0;
    assert(mt7996_set_eml_op_mode(&hw,&vif,&sta,&e)==0 && !sent && !ms.tx8_emlsr_links);
    e.control=2;
    assert(mt7996_set_eml_op_mode(&hw,&vif,&sta,&e)==-EOPNOTSUPP);
    e.control=1;
    for(unsigned bits=0;bits<65536;bits++) {
        e.link_bitmap=bits;
        int bands=mt7996_tx8_emlsr_bands(&d,&vif,&sta,&e);
        if (bits&~sta.valid_links || hweight16(bits)<2)
            assert(bands<0);
        else
            assert(bands==((!!(bits&BIT(7))) | (!!(bits&BIT(2))<<1) | (!!(bits&BIT(12))<<2)));
    }
    e.link_bitmap=sta.valid_links;
    vl[2].mt76.band_idx=1;
    assert(mt7996_tx8_emlsr_bands(&d,&vif,&sta,&e)<0);
    vl[2].mt76.band_idx=2;
    sl[2].connected=false;
    assert(mt7996_tx8_emlsr_bands(&d,&vif,&sta,&e)<0);
    assert(select_tid(1)==&sl[1].wcid);
    sl[2].connected=true;
    sl[2].wcid.sta=0;
    assert(select_tid(1)==&sl[1].wcid);
    sl[2].wcid.sta=1;
    d.mt76.wcid[102]=NULL;
    assert(select_tid(1)==&sl[1].wcid);
    vif.active_links=BIT(id[0]);
    assert(!select_tid(0));
    assert(!locks && d.tx8_emlsr_updates==2);
    return n;
}

/* Simulate the firmware learning a pair, reassociation,
 * power transitions and all six orderings of the physical radios. */
int exercise_air(void)
{
    struct ieee80211_key_conf key={.flags=IEEE80211_KEY_FLAG_PAIRWISE,.link_id=-1,.keyidx=1};
    struct sk_buff skb={.headlen=128,.priority=3,.data={2,3,4,5,6,8},
        .info={.control={.vif=&vif,.hw_key=&key},.flags=IEEE80211_TX_CTL_HW_80211_ENCAP}};
    int cases=0;
    for(int a=0;a<3;a++)for(int b=0;b<3;b++) {
        if (a==b) continue;
        int c=3-a-b;
        setup();
        ms.deflink_id=ms.fw_mld_link_id=id[a];
        ms.seclink_id=ms.fw_sec_link_id=id[b];
        ms.peer_mld_links=sta.valid_links;
        u32 pair=(100+a)|((100+b)<<16);
        mt7996_tx8_pair_result(&ms,pair,sta.valid_links,0);
        sta.eml_cap=0;
        memcpy(sta.addr,skb.data,6);
        for(int i=0;i<3;i++) {
            peer[i].w1700k_nstr=0;
            peer[i].w1700k_peer_cap= i==a ? 0 : 2;
        }
        tx8_third_tids=0;
        assert(!mt7996_tx8_air_phy(&d.mt76,&q,&sl[b].wcid,&skb));
        for(int mask=0;mask<256;mask++) {
            tx8_third_tids=mask;
            for(int tid=0;tid<8;tid++) {
                skb.priority=tid;
                struct mt76_wcid *wire=select_tid(tid);
                assert(wire==&sl[tid%2?b:a].wcid);
                struct mt76_phy *air=mt7996_tx8_air_phy(&d.mt76,&q,wire,&skb);
                assert(air==((mask&BIT(tid))?&phys[c]:NULL));
                assert(wire->idx!=sl[c].wcid.idx);
                cases++;
            }
        }
        tx8_third_tids=BIT(3); q.tid=skb.priority=3;
#define CHECK_NO_AIR(expr,val) do { typeof(expr) saved=(expr); (expr)=(val); \
    assert(!mt7996_tx8_air_phy(&d.mt76,&q,&sl[b].wcid,&skb)); (expr)=saved; } while(0)
        for(int i=0;i<3;i++) {
            CHECK_NO_AIR(sl[i].wcid.flags, BIT(MT_WCID_FLAG_PS));
            CHECK_NO_AIR(sl[i].wcid.hw_key_idx, 0xff);
            CHECK_NO_AIR(peer[i].w1700k_nstr, BIT(id[(i+1)%3]));
            CHECK_NO_AIR(peer[i].w1700k_peer_cap, 1);
            CHECK_NO_AIR(d.mt76.wcid[100+i], NULL);
            CHECK_NO_AIR(vif.link_conf[id[i]], NULL);
            CHECK_NO_AIR(conf[i].enable_beacon,false);
            CHECK_NO_AIR(conf[i].csa_active,true);
            CHECK_NO_AIR(vif.dormant_links,BIT(id[i]));
            CHECK_NO_AIR(vif.suspended_links,BIT(id[i]));
            CHECK_NO_AIR(sl[i].connected, false);
            CHECK_NO_AIR(phys[i].offchannel, true);
            CHECK_NO_AIR(phys[i].state, BIT(MT76_RESET));
            CHECK_NO_AIR(vif.active_links, vif.active_links & ~BIT(id[i]));
        }
        CHECK_NO_AIR(peer[c].w1700k_peer_cap,0);
        CHECK_NO_AIR(sta.eml_cap,IEEE80211_EML_CAP_EMLSR_SUPP);
        CHECK_NO_AIR(sta.eml_cap,IEEE80211_EML_CAP_EMLMR_SUPPORT);
        CHECK_NO_AIR(ms.tx8_emlsr_links,sta.valid_links);
        CHECK_NO_AIR(ms.tx8_pair,0);
        CHECK_NO_AIR(ms.tx8_air_gate,MT7996_AIR_WAIT);
        CHECK_NO_AIR(ms.tx8_air_gate,MT7996_AIR_STOP);
        CHECK_NO_AIR(ms.tx8_setup_links,0);
        CHECK_NO_AIR(ms.conn_state,1);
        CHECK_NO_AIR(mv.tx8_changing,1);
        CHECK_NO_AIR(skb.info.control.hw_key,NULL);
        CHECK_NO_AIR(key.link_id,0);
        CHECK_NO_AIR(key.flags,0);
        CHECK_NO_AIR(skb.protocol,ETH_P_PAE);
        CHECK_NO_AIR(skb.info.control.flags,IEEE80211_TX_CTRL_PORT_CTRL_PROTO);
        CHECK_NO_AIR(skb.info.control.flags,IEEE80211_TX_CTRL_PS_RESPONSE);
        CHECK_NO_AIR(skb.info.flags,0);
        CHECK_NO_AIR(skb.headlen,13);
        CHECK_NO_AIR(skb.data[0],1);
#undef CHECK_NO_AIR
        /* The original peer pair is immutable. Linux's choice of a
         * successor and a later STA_REC cannot name a third TX WCID. */
        ms.seclink_id=id[c];
        assert(select_tid(3)==&sl[b].wcid);
        ms.tx_released_links=BIT(id[b]);
        assert(select_tid(3)==&sl[a].wcid);
        u32 candidate=(100+a)|((100+c)<<16);
        mt7996_tx8_pair_result(&ms,candidate,sta.valid_links,-EIO);
        assert(select_tid(3)==&sl[a].wcid);
        assert(!mt7996_tx8_named(&ms,100+c));
        mt7996_tx8_pair_result(&ms,candidate,sta.valid_links,0);
        assert(select_tid(3)==&sl[a].wcid);
        mt7996_tx8_pair_result(&ms,0,sta.valid_links,0);
        assert(ms.tx8_pair==candidate);
        mt7996_tx8_pair_result(&ms,(100+b)|((100+a)<<16),sta.valid_links,-EIO);
        assert(!select_tid(3));
    }
    return cases;
}

/* One test per ordered radio pair, TID and kind of status. A timeout
 * never gets a synthetic TXS. The old generation may also respond late.
 */
int exercise_trials(void)
{
    int cases=0;
    for (int anchor=0;anchor<3;anchor++)
    for (int target=0;target<3;target++) {
        if (anchor==target) continue;
        int other=3-anchor-target;
        for (u32 tid=0;tid<8;tid++)
        for (int fault=0;fault<17;fault++) {
            setup();
            struct mt76_wcid *w=&sl[anchor].wcid;
            struct sk_buff skb={.priority=tid};
            struct mt7996_tx8_probe *p=&d.tx8_probe[target];
            *p=(struct mt7996_tx8_probe){};
            u32 pair=w->idx|((100+other)<<16);
            mt7996_tx8_pair_result(&ms,pair,sta.valid_links,0);
            u32 tag=mt7996_tx8_air_begin(&ms,anchor,target);
            assert(tag & MT7996_AIR_WAIT);
            assert(!mt7996_tx8_air_begin(&ms,anchor,target));
            assert(!mt7996_tx8_air_begin(&ms,other,target));
            skb.cb=(struct mt76_tx_cb){.tx8_air=tag,.wcid=w->idx,.pktid=20};
            u32 txs[12]={[0]=(tid<<26)|BIT(15),[2]=target<<28,[5]=BIT(25)};
            if (fault==1) txs[2]=anchor<<28;
            if (fault==2) txs[2]=3u<<28;
            if (fault==3) txs[0]^=BIT(26);
            if (fault==4) txs[0]&=~BIT(15);
            if (fault==5) txs[5]=0;
            if (fault>=6 && fault<=12) txs[0]|=BIT(fault+10);
            if (fault==13) skb.cb.pktid++;
            if (fault==14) skb.cb.wcid++;
            if (fault==15) mt7996_tx8_pair_result(&ms,pair,sta.valid_links,0);
            if (fault!=16) mt7996_tx8_air_status(&d,w,&skb,20,txs);
            if (!fault) {
                assert(p->matched==1 && p->confirmed==1);
                u32 allowed=mt7996_tx8_air_begin(&ms,anchor,target);
                assert(allowed && !(allowed&MT7996_AIR_WAIT));
                assert(mt7996_tx8_air_begin(&ms,other,target)&MT7996_AIR_WAIT);
                /* A later contradiction closes both experimental paths. */
                skb.cb.tx8_air=allowed;
                txs[2]=other<<28;
                mt7996_tx8_air_status(&d,w,&skb,20,txs);
                assert(p->wrong_band==1 && (ms.tx8_air_gate&MT7996_AIR_STOP));
            } else if (fault<=12) {
                assert(!p->matched && !p->confirmed && p->wrong_band+p->failed==1);
                assert(ms.tx8_air_gate&MT7996_AIR_STOP);
            } else if (fault==15) {
                assert(p->stale==1 && !(ms.tx8_air_gate&~MT7996_AIR_EPOCH));
            } else {
                assert(ms.tx8_air_gate&MT7996_AIR_WAIT);
                assert(!p->matched && !p->confirmed && p->stale==(fault!=16));
            }
            if (fault!=15) assert(!mt7996_tx8_air_begin(&ms,anchor,target));
            mt7996_tx8_pair_result(&ms,pair,sta.valid_links,0);
            assert(mt7996_tx8_air_begin(&ms,anchor,target)&MT7996_AIR_WAIT);
            assert(!mt7996_tx8_air_finish(&ms,tag,true));
            cases++;
        }
    }
    ms.tx8_air_gate=MT7996_AIR_EPOCH;
    mt7996_tx8_air_reset(&ms,false);
    assert(!mt7996_tx8_air_begin(&ms,0,1));
    return cases;
}

/* The native driver is sampled once per TXQ opportunity. Link IDs are
 * deliberately unrelated to physical band numbers. Only time, pending
 * host frames and per-peer signal measurements are supplied here.
 */
void latency_pair(int a, int b, unsigned mask)
{
    setup();
    tx8_latency_tids=mask;
    tx8_third_tids=0;
    tx8_tid_secondary=0xaa;
    mv.tx8_changing=0;
    sta.eml_cap=0;
    ms.deflink_id=ms.fw_mld_link_id=id[a];
    ms.seclink_id=ms.fw_sec_link_id=id[b];
    ms.peer_mld_links=sta.valid_links;
    mt7996_tx8_pair_result(&ms,(100+a)|((100+b)<<16),sta.valid_links,0);
    for(int i=0;i<3;i++) {
        peer[i].w1700k_peer_cap=i==a ? 0 : 2;
        peer[i].w1700k_nstr=0;
    }
}

int latency_select(u32 tick, u8 tid, unsigned p0, unsigned p1, unsigned p2)
{
    unsigned pending[]={p0,p1,p2};
    static const u8 ac[]={2,3,3,2,1,1,0,0};
    jiffies=tick;
    q.ac=ac[tid];
    for (int i=0;i<3;i++) {
        sl[i].tx8_signal=((u64)tick<<8)|55;
        d.mt76.tx8_band[i].submitted=1000+pending[i];
        d.mt76.tx8_band[i].txfree=1000;
    }
    struct mt76_wcid *wire=select_tid(tid);
    return wire ? wire->phy_idx : -1;
}

int exercise_latency(void)
{
    unsigned count=0;
    for (int a=0;a<3;a++) for(int b=0;b<3;b++) {
        if (a==b) continue;
        for(int i=0;i<8;i++) {
            unsigned pending[3]={0};
            int preferred=i&1 ? b : a;
            int target=i&1 ? a : b;
            pending[preferred]=144;
            latency_pair(a,b,0xf9);
            assert(latency_select(1000,i,pending[0],pending[1],pending[2])==
                   ((0xf9 & BIT(i)) ? target : preferred));
            latency_pair(a,b,0);
            assert(latency_select(1000,i,pending[0],pending[1],pending[2])==preferred);
            count+=2;
        }
    }
    latency_pair(1,2,0xf9);
    assert(latency_select(1000,6,0,100,0)==2);
    assert(latency_select(1001,6,0,0,200)==2); /* same burst */
    assert(latency_select(1050,6,0,0,200)==2); /* hold */
    assert(latency_select(1070,6,0,0,200)==1);
    assert(latency_select(1071,5,0,100,0)==2); /* independent TID */
    assert(latency_select(1071,1,0,0,100)==2); /* background */
    assert(latency_select(1071,4,0,7,0)==1);
    assert(latency_select(1071,7,0,0,8)==1);
    assert(latency_select(1071,0,0,31,0)==1);
    assert(latency_select(1071,3,0,0,32)==1);
    count+=10;
    latency_pair(1,2,0xf9);
    assert(latency_select(UINT32_MAX-30,6,0,99,0)==2);
    assert(latency_select(4,6,0,0,99)==2);
    assert(latency_select(45,6,0,0,99)==1);
    count+=3;

    latency_pair(1,2,0xf9);
    q.ac=IEEE80211_AC_VO;
    jiffies=1000;
    sl[1].tx8_signal=sl[2].tx8_signal=((u64)jiffies<<8)|56;
    d.mt76.tx8_band[1].submitted=100;
#define KEEP(expr,bad) do { typeof(expr) saved=(expr); (expr)=(bad); ms.tx8_burst[6]=0; \
    assert(select_tid(6)==&sl[1].wcid); (expr)=saved; count++; } while (0)
    KEEP(sl[2].tx8_signal, 0);
    KEEP(sl[2].tx8_signal, ((u64)249<<8)|56);
    KEEP(sl[2].tx8_signal, ((u64)1000<<8)|81);
    KEEP(sl[2].tx8_signal, ((u64)1000<<8)|69);
    KEEP(sl[2].wcid.flags, BIT(MT_WCID_FLAG_PS));
    KEEP(sl[2].wcid.hw_key_idx, 2);
    KEEP(sta.wme, false);
    KEEP(phys[2].offchannel, true);
    KEEP(phys[2].state, BIT(MT76_RESET));
    KEEP(phys[2].state, 0);
    KEEP(conf[2].csa_active, true);
    KEEP(conf[2].enable_beacon, false);
    KEEP(vif.suspended_links, BIT(id[2]));
    KEEP(vif.dormant_links, BIT(id[2]));
    KEEP(vif.active_links, BIT(id[1]));
    KEEP(ms.tx8_setup_links,0);
    mv.tx8_changing=1;
    assert(!select_tid(6)); count++;
    mv.tx8_changing=0;
    ms.tx8_peer_changing=true;
    assert(!select_tid(6)); count++;
    ms.tx8_peer_changing=false;
    KEEP(peer[2].w1700k_nstr, BIT(id[1]));
    KEEP(peer[1].w1700k_nstr, BIT(id[2]));
    KEEP(peer[2].w1700k_peer_cap,0);
    KEEP(peer[2].w1700k_peer_cap,16);
    KEEP(sta.eml_cap,IEEE80211_EML_CAP_EMLSR_SUPP);
    KEEP(sta.eml_cap,IEEE80211_EML_CAP_EMLMR_SUPPORT);
    KEEP(sta.link[id[1]],NULL);
    KEEP(sta.link[id[2]],NULL);
    KEEP(tx8_third_tids,BIT(6));
    KEEP(d.mt76.tx8_band[1].txfree,101);
    KEEP(d.mt76.tx8_band[1].submitted,MT7996_TOKEN_SIZE+1);
    KEEP(rings[1].blocked,true);
    KEEP(rings[1].stopped,true);
    KEEP(rings[1].queued,1020);
    KEEP(rings[1].queued,-1);
    KEEP(rings[1].queued,MT7996_NPU_TX_RING_SIZE+1);
    KEEP(rings[1].ndesc,512);
    KEEP(rings[1].npu,false);
    KEEP(phys[2].q_tx[0],NULL);
    KEEP(q.ac,4);
#undef KEEP
    ms.tx8_burst[6]=0;
    assert(select_tid(6)==&sl[2].wcid);
    mt7996_tx8_pair_result(&ms,101|(102<<16),sta.valid_links,-EIO);
    assert(!ms.tx8_burst[6] && select_tid(6)==&sl[1].wcid);
    latency_pair(0,1,0xf9);
    rings[0].blocked=true;
    assert(latency_select(500,6,0,0,0)==1);
    rings[0].blocked=false;
    rings[1].queued=80;
    assert(latency_select(600,6,0,0,0)==0);
    latency_pair(1,2,0xf9);
    rings[1].queued=700;
    assert(latency_select(700,6,0,0,0)==1); /* shared ring cancels */
    assert(latency_select(800,6,0,100,0)==2);
    sl[2].wcid.flags=BIT(MT_WCID_FLAG_PS);
    assert(select_tid(6)==&sl[1].wcid);
    count+=7;

    /* A corrupt depth must not be interpreted as a reason to move
     * between distinct rings. A legitimate full ring is backpressure. */
    for (int invalid=0;invalid<2;invalid++) {
        int depth=invalid ? -1 : MT7996_NPU_TX_RING_SIZE+1;
        latency_pair(0,1,0xf9);
        rings[0].queued=depth;
        assert(latency_select(1000,6,80,0,0)==0);
        rings[0].queued=0;
        rings[1].queued=depth;
        assert(latency_select(1100,6,80,0,0)==0);
        count+=2;
    }
    latency_pair(0,1,0xf9);
    rings[0].queued=MT7996_NPU_TX_RING_SIZE;
    assert(latency_select(1000,6,0,0,0)==1);
    count++;

    /* Check both sides of the 63-tick hold as the timestamp wraps. */
    latency_pair(1,2,0xf9);
    u32 then=(1u<<25)-31;
    assert(latency_select(then,6,0,90,0)==2);
    assert(latency_select(then+61,6,0,0,90)==2);
    assert(latency_select(then+63,6,0,0,90)==1);
    count+=3;

    /* Key/role mismatches must not inherit a previous decision. */
    latency_pair(1,2,0xf9);
    sl[1].wcid.hw_key_idx=sl[2].wcid.hw_key_idx=0xff;
    assert(latency_select(1000,6,0,80,0)==1);
    sl[1].wcid.hw_key_idx=sl[2].wcid.hw_key_idx=1;
    assert(latency_select(1050,6,0,80,0)==2);
    jiffies=1150;
    d.mt76.tx8_band[1].txfree=d.mt76.tx8_band[1].submitted;
    sl[2].tx8_signal=((u64)1150<<8)|83;
    unsigned restored=d.tx8_latency_restore;
    assert(select_tid(6)==&sl[1].wcid);
    assert(d.tx8_latency_restore==restored+1);
    ms.deflink_id=ms.fw_mld_link_id=id[2];
    ms.seclink_id=ms.fw_sec_link_id=id[1];
    ms.tx8_pair=102|(101<<16);
    assert(latency_select(1151,6,0,0,0)==2);
    conf[2].csa_active=true;
    assert(select_tid(6)==&sl[1].wcid);
    conf[1].enable_beacon=false;
    assert(!select_tid(6));
    return count+7;
}

static void sample_signal(u32 tick, int preferred, int alternate)
{
    jiffies=tick;
    sl[1].tx8_signal=mt7996_tx8_rssi_sample(&sl[1],preferred);
    sl[2].tx8_signal=mt7996_tx8_rssi_sample(&sl[2],alternate);
}

int exercise_fade(void)
{
    latency_pair(1,2,0xf9);
    q.ac=IEEE80211_AC_VO;
    sample_signal(1000,-82,-55);
    assert(select_tid(6)==&sl[1].wcid);
    sample_signal(1000,-84,-50); /* two pollers in one tick */
    assert(select_tid(6)==&sl[1].wcid);
    sample_signal(1124,-83,-60);
    assert(select_tid(6)==&sl[1].wcid);
    sample_signal(1125,-83,-60);
    assert(select_tid(6)==&sl[1].wcid); /* no gap between bursts */
    sample_signal(1130,-83,-68);
    assert(select_tid(6)==&sl[1].wcid); /* alternate below -67 dBm */
    sample_signal(1135,-83,-60);
    d.mt76.tx8_band[2].submitted=1;
    assert(select_tid(6)==&sl[1].wcid); /* worse queue */
    d.mt76.tx8_band[1].submitted=d.mt76.tx8_band[2].submitted=9;
    jiffies=1140;
    assert(select_tid(6)==&sl[1].wcid); /* neither link quiet */
    d.mt76.tx8_band[1].submitted=d.mt76.tx8_band[2].submitted=0;
    unsigned old=d.tx8_latency_fade;
    sample_signal(1145,-83,-60);
    assert(select_tid(6)==&sl[2].wcid && old+1==d.tx8_latency_fade);
    sample_signal(1200,-50,-86);
    assert(select_tid(6)==&sl[2].wcid);
    sample_signal(1210,-50,-86);
    assert(select_tid(6)==&sl[1].wcid);
    sample_signal(1215,-87,-54);
    sample_signal(1470,-88,-53); /* sample gap breaks the streak */
    assert(select_tid(6)==&sl[1].wcid);
    sample_signal(1500,-128,-54);
    assert(!sl[1].tx8_signal && select_tid(6)==&sl[1].wcid);
    sample_signal(1510,0,-54);
    assert(!sl[1].tx8_signal);
    sample_signal(UINT32_MAX-100,-86,-55);
    sample_signal(25,-85,-54);
    assert(select_tid(6)==&sl[2].wcid);
    jiffies=800;
    assert(select_tid(6)==&sl[1].wcid); /* all samples expired */
    return 15;
}
