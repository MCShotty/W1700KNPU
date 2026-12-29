/* SPDX-License-Identifier: GPL-2.0-only */
/* Driver extracts with modeled mac80211 iteration, queue cleanup and MCU boundary. */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16, __le16;
typedef uint32_t u32, __le32;
typedef int64_t atomic64_t, s64;
typedef unsigned long long u64;
#define DECLARE_FLEX_ARRAY(type,name) struct { struct {} __pad_##name; type name[]; }
#define atomic64_xchg atomic_xchg
#define atomic64_inc atomic_inc
#define atomic64_add(v,p) (*(p) += (v))
#define atomic64_read(p) (*(p))
#define atomic64_try_cmpxchg(p,old,new) __atomic_compare_exchange_n(p,old,new,false,__ATOMIC_SEQ_CST,__ATOMIC_SEQ_CST)
#define min_t(t,a,b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define HZ 100
#define USEC_PER_SEC 1000000
#define MT7996_MAX_RADIOS 3
static u32 jiffies=100,tx8_airtime_us=100000;
static bool tx8_mcu_counters;
typedef unsigned int atomic_t;
enum {
    IEEE80211_AC_VO, IEEE80211_AC_VI, IEEE80211_AC_BE, IEEE80211_AC_BK,
    IEEE80211_NUM_ACS, MT_TXQ_PSD=4, MT_TXQ_BE=IEEE80211_AC_BE,
    MT_BAND1=1, MT_BAND2=2, MT7996_MAX_INTERFACES=19, NL80211_IFTYPE_AP=3,
    MT76_STATE_RUNNING=0, MT76_RESET=1
};
#define BIT(n) (1u<<(n))
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define __packed __attribute__((packed))
#define cpu_to_le16(x) (x)
#define fls(x) (32-__builtin_clz(x))
#define lockdep_assert_held(p) ((void)0)
#define test_bit(n,p) (*(p)&BIT(n))
#define atomic_xchg(p,v) __atomic_exchange_n(p,v,__ATOMIC_SEQ_CST)
#define atomic_inc(p) (++*(p))
#define kzalloc(sz,g) (fail_alloc ? NULL : calloc(1,sz))
#define kfree(p) free(p)
#define mt76_npu_io_admit(m) ((m)->closed)
#define mt7996_vif_link(dev,vif,i) ((vif)->links[i])
#define mt7996_vif_conf_link(dev,vif,info) ((vif)->links[(info)->link_id])
#define mt7996_vif_link_phy(l) ((l)->phy)
#define for_each_vif_active_link(vif,info,id) \
    for ((id)=0; (id)<8; (id)++) if (((vif)->active & BIT(id)) && ((info)=(vif)->configs[id]))
#define ieee80211_iterate_active_interfaces_atomic(hw,flags,func,data) do { \
    in_rcu=true; func(data,NULL,&vif); in_rcu=false; \
} while (0)
#define mt76_queue_tx_cleanup(dev,q,flush) do { assert(!flush); visits[(q)->id]++; } while (0)

struct ieee80211_tx_queue_params { u16 aifs,cw_min,cw_max,txop; };
#include "wmm-types.inc"
struct ieee80211_bss_conf { u8 link_id; bool enable_beacon, qos, csa_active; };
struct ieee80211_hw {};
struct mt76_queue { unsigned id; };
struct channel { u32 center_freq; };
struct mt76_phy { struct { struct channel *chan; u8 width; } chandef;
    u32 aggr_stats[16];
    struct mt76_queue *q_tx[5]; u8 band_idx; bool offchannel; unsigned state; };
struct mt7996_phy { struct mt76_phy *mt76; struct mt7996_dev *dev; struct mt76_mib_stats mib; };
struct mt76_dev { bool tx8_dual,closed; struct mt76_phy *phys[3]; struct { bool wed; } mmio; };
struct mt7996_dev {
    struct { atomic_t missed; u32 seq; } airtime;
    struct mt76_dev mt76;
    struct mt7996_tx8_counters tx8_hw[3];
    atomic64_t tx8_bad_event,tx8_no_station,tx8_poll_errors;
    struct mt76_phy mphy;
    struct mt7996_tx8_wmm tx8_wmm[3];
};
struct mt7996_vif_link {
    struct {u8 idx,band_idx;} mt76;
    struct mt7996_phy *phy;
    struct mt7996_tx8_edca tx8_edca;
    bool tx8_valid;
};
struct mt7996_vif { struct mt7996_vif_link_info link_info[8]; };
struct ieee80211_vif {
    struct mt7996_vif *drv_priv;
    struct mt7996_vif_link *links[8];
    struct ieee80211_bss_conf *configs[8];
    unsigned active,type;
};
static struct ieee80211_vif vif;
static unsigned visits[6],calls;
static bool in_rcu,fail_alloc,fail_send,tx8_wmm_guard;
struct tlv {};
struct sk_buff { u8 header[4]; struct edca ac[4]; };
static struct sk_buff packet;
static unsigned next;
static struct sk_buff *alloc_packet(int len)
{
    assert(!in_rcu && len==sizeof(packet));
    memset(&packet,0,sizeof(packet));
    next=0;
    return &packet;
}
static int send_packet(void)
{
    assert(!in_rcu && next==4);
    calls++;
    return fail_send ? -EIO : 0;
}
#define mt76_mcu_msg_alloc(dev,data,len) alloc_packet(len)
#define skb_put_data(skb,hdr,len) memcpy((skb)->header,hdr,len)
#define mt7996_mcu_add_uni_tlv(skb,tag,len) ((struct tlv *)&(skb)->ac[next++])
#define mt76_mcu_skb_send_msg(dev,skb,cmd,wait) send_packet()
#include "wmm-functions.inc"
#include "airtime.h"

static void check_packet(unsigned bss,unsigned be)
{
    assert(packet.header[0]==bss);
    const int exp[][4]={{3,4,6,be},{7,4,10,0},{1,3,4,94},{1,2,3,47}};
    for(unsigned i=0;i<4;i++){
        struct edca *p=&packet.ac[i];
        assert(p->queue==i && p->set==15 && p->aifs==exp[i][0]);
        assert(p->cw_min==exp[i][1] && p->cw_max==exp[i][2] && p->txop==exp[i][3]);
    }
}
static void sample(struct mt7996_phy *p,unsigned n,unsigned expected)
{
    unsigned before=calls;
    p->dev->tx8_wmm[p->mt76->band_idx].other=n;
    for(int i=0;i<9;i++) mt7996_tx8_wmm_poll(p);
    assert(calls==before);
    mt7996_tx8_wmm_poll(p);
    assert(calls==before+expected);
}
static void check_aliases(struct mt7996_dev *dev)
{
    struct mt76_queue q[]={{0},{1},{2},{3},{4},{5}};
    for(unsigned i=0;i<3;i++){
        dev->mt76.phys[i]->q_tx[MT_TXQ_BE]=&q[!!i];
        dev->mt76.phys[i]->q_tx[MT_TXQ_PSD]=&q[!!i];
    }
    dev->mt76.tx8_dual=false;
    mt7996_tx8_clean_queues(dev);
    assert(visits[0]==2 && visits[1]==4);
    dev->mt76.tx8_dual=true;
    memset(visits,0,sizeof(visits));
    mt7996_tx8_clean_queues(dev);
    assert(visits[0]==1 && visits[1]==1);
    dev->mt76.phys[2]->q_tx[MT_TXQ_PSD]=&q[2];
    memset(visits,0,sizeof(visits));
    mt7996_tx8_clean_queues(dev);
    assert(visits[0]==2 && visits[1]==3 && visits[2]==1);
    dev->mt76.phys[2]=NULL;
    memset(visits,0,sizeof(visits));
    mt7996_tx8_clean_queues(dev);
    assert(visits[0]==2 && visits[1]==2);
}
int main(void)
{
    for (unsigned int q=0;q<256;q++)
        assert(mt7996_tx8_non_be(q)==(q==0 || q==1 || q==3));
    struct mt7996_dev dev={0};
    struct channel chan[3]={{2412},{5180},{6135}};
    struct mt76_phy m[3]={0};
    struct mt7996_phy phy[3]={0};
    struct mt7996_vif private={0};
    struct mt7996_vif_link links[3]={0};
    struct ieee80211_bss_conf info[3]={0};
    const unsigned ids[]={7,2,5};
    vif.type=NL80211_IFTYPE_AP;
    vif.drv_priv=&private;
    dev.mt76.tx8_dual=true;
    for(int i=0;i<3;i++){
        unsigned id=ids[i];
        dev.mt76.phys[i]=i?&m[i]:&dev.mphy;
        phy[i].mt76=dev.mt76.phys[i]; phy[i].dev=&dev;
        phy[i].mt76->chandef.chan=&chan[i];
        phy[i].mt76->band_idx=i; phy[i].mt76->state=1;
        info[i]=(struct ieee80211_bss_conf){id,true,true,false};
        links[i].mt76.idx=14+i; links[i].mt76.band_idx=i; links[i].phy=&phy[i];
        vif.configs[id]=&info[i]; vif.links[id]=&links[i]; vif.active|=BIT(id);
        struct ieee80211_tx_queue_params ac[]={{1,3,7,47},{1,7,15,94},{3,15,63,i==1?63:0},{7,15,1023,0}};
        for(int j=0;j<4;j++) assert(!mt7996_conf_tx(NULL,&vif,id,j,&ac[j]));
        assert(!mt7996_mcu_set_tx(&dev,&vif,&info[i]));
        check_packet(14+i,i==1?63:0);
    }
    struct mt7996_phy *p=&phy[1];
    struct mt7996_tx8_wmm *w=&dev.tx8_wmm[1];
    sample(p,201,0);
    assert(!w->limited && !links[1].tx8_valid);
    tx8_wmm_guard=true;
    for(int i=0;i<3;i++) assert(!mt7996_mcu_set_tx(&dev,&vif,&info[i]));
    sample(&phy[0],201,0);
    sample(&phy[2],201,0);
    sample(p,200,0);
    sample(p,201,1); check_packet(15,0);
    sample(p,300,0);
    assert(w->limited && links[1].tx8_edca.ac[0].txop==63);
    private.link_info[2].queue_params[0].txop=31;
    assert(!mt7996_mcu_set_tx(&dev,&vif,&info[1]));
    check_packet(15,0);
    sample(p,200,1); check_packet(15,31);
    fail_send=true;
    sample(p,201,1); assert(w->retry && w->errors==1);
    fail_send=false;
    sample(p,201,1); check_packet(15,0); assert(!w->retry);
    sample(p,0,1); check_packet(15,31);
    dev.mt76.closed=true; sample(p,250,0); dev.mt76.closed=false;
    p->mt76->offchannel=true; sample(p,250,0); p->mt76->offchannel=false;
    p->mt76->state|=BIT(MT76_RESET); sample(p,250,0); p->mt76->state=1;
    fail_alloc=true; sample(p,250,0); fail_alloc=false;
    assert(w->errors==2 && !w->limited);
    info[1].csa_active=true; sample(p,250,0);
    info[1].csa_active=false; sample(p,250,1); check_packet(15,0);
    sample(p,0,1); check_packet(15,31);
    links[1].mt76.idx=50; sample(p,201,0);
    links[1].mt76.idx=15; sample(p,0,1);
    vif.active&=~BIT(2); sample(p,201,0);
    vif.active|=BIT(2); sample(p,0,1);
    chan[1].center_freq=5260;
    sample(p,201,0); sample(p,0,0);
    assert(!mt7996_mcu_set_tx(&dev,&vif,&info[1]));
    p->mt76->chandef.width=1;
    sample(p,201,0); sample(p,0,0);
    assert(!mt7996_mcu_set_tx(&dev,&vif,&info[1]));
    sample(p,250,1); check_packet(15,0);
    sample(p,0,1); check_packet(15,31);
    check_mib(phy);
    check_counters(phy);
    info[1].enable_beacon=false;
    assert(!mt7996_mcu_set_tx(&dev,&vif,&info[1]) && !links[1].tx8_valid);
    sample(p,250,0);
    check_aliases(&dev);
    printf("{\"guard_updates\":%u,\"injected_errors\":%u,\"cleanup_before\":6,\"cleanup_after\":2,\"mib_bands\":3,\"wide_per\":true,\"airtime_rows\":%lld,\"bad_events\":%lld,\"no_station\":%lld}\n",
           w->updates,w->errors,(long long)dev.tx8_hw[1].airtime_rows,
           (long long)dev.tx8_bad_event,(long long)dev.tx8_no_station);
    return 0;
}
