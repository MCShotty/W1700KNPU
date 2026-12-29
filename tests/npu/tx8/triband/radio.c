/* SPDX-License-Identifier: GPL-2.0-only */
/* Kernel services and radio objects for the compiled mt76 function extracts.
 * No device or physical address is accessed. */
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
enum mt76_band_id { MT_BAND0, MT_BAND1, MT_BAND2 };
enum { MT7996_TXQ_BAND0=18, MT7996_TXQ_BAND1=19, MT7996_TXQ_BAND2=21,
       MT7996_NPU_TX_RING_SIZE=1024, MT7996_WTBL_STA=2047, MT_QFLAG_WED_RING=3,
       DEV_PATH_MTK_WDMA=1, IEEE80211_MLD_MAX_NUM_LINKS=15 };
#define MT_WCID_FLAG_PS 0
#define CONN_STATE_PORT_SECURE 2
#define IEEE80211_EML_CAP_EMLSR_SUPP 1
#define test_bit(bit,addr) (*(addr)&BIT(bit))
#define BIT(x) (1u<<(x))
#define ARRAY_SIZE(x) (sizeof(x)/sizeof(x[0]))
#define BUILD_BUG_ON(x) _Static_assert(!(x),"size")
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define FIELD_GET(m,x) (((x)&(m))>>__builtin_ctz(m))
#define FIELD_PREP(m,x) (((u32)(x)<<__builtin_ctz(m))&(m))
#define MT_INT_TX_DONE_BAND0 BIT(30)
#define MT_INT_TX_DONE_BAND1 BIT(31)
#define MT_INT_TX_DONE_BAND2 BIT(15)
#define TXQ_CONFIG(i,base,mask,idx) do {id[i]=(idx); irq[i]=(mask);} while (0)
#define MT_NPU_Q_TX(n) (BIT(9)|(n))
#define mt76_queue_is_npu_tx(q) ((q)->flags&BIT(9))
#define mt76_queue_is_emi(q) 0
#define mt76_queue_is_wed_rro(q) 0
#define is_mt7992(d) 0
#define is_mt7990(d) 0
#define MT7996_DUP_WTBL_NUM 80
#define is_mt7996(d) 1
#define mt7996_hw_dev(h) ((h)->dev)
#define atomic_read(p) (*(p))
#define atomic_inc(p) (++*(p))
#define atomic_dec(p) (--*(p))
#define atomic64_inc(p) (++*(p))
#define __ffs(x) __builtin_ctz(x)
#define hweight16(x) __builtin_popcount(x)
#define ether_addr_equal(a,b) (!memcmp(a,b,6))
#define rcu_dereference(p) (p)
#define IS_ENABLED(x) 1
#define synchronize_net() (++syncs)
#define mt7996_npu_bypass_flow_cleanup(a,b,c) (++flushes)
#define mt76_npu_device_active(d) ((d)->active)
#define mt76_ppe_device_active(d) ((d)->ppe)
#define mt76_npu_io_admit(d) ((d)->closed)
#define mtk_wed_device_active(w) ((w)->active)
#define mt7996_sta_wed(d,s) (&(d)->wed)
#define ieee80211_hw_check(h,f) 0
#define mtk_wed_is_amsdu_supported(w) 0
#define MT_DMA_RRO_EN BIT(31)
#define MT_QFLAG_WED_RRO_EN BIT(7)
#define Q_WRITE(q,f,v) ((q)->host.f=(v))
#define writel(v,p) (*(p)=(v))
#define mt76_dma_read_dma_idx(q,n) (n)
#define mt76_get_txwi_ptr(dev,t) ((t)->txwi)
#define dma_sync_single_for_device(...) ((void)0)
#define dma_wmb() __atomic_thread_fence(__ATOMIC_RELEASE)
#define NPU_TX_DMA_DESC_LEN_MASK (8191u<<18)
#define NPU_TX_DMA_DESC_VEND_LEN_MASK (131071u<<1)
#define NPU_TX_DMA_DESC_DONE_MASK 1
#define NPU_TXWI_LEN 192
#define MT76_NPU_TX_RESERVED 5
#define min_t(t,a,b) ((t)(a)<(t)(b)?(a):(b))
#define dev_warn(...) ((void)0)
#define mt76_npu_get_msg(n,b,c,p,f) (*(p)=(0x83000000u+((b)<<16)),0)
#define mt76_npu_send_msg(n,b,c,v,f) ((void)(v),0)
struct mt76_queue_regs { u32 desc_base,ring_size,cpu_idx,dma_idx; };
struct airoha_npu_tx_dma_desc { u32 ctrl,addr; uint64_t reserved; u8 txwi[192]; };
struct mt76_txwi_cache { u8 txwi[76]; u32 npu_dma_len,npu_dma_addr; };
struct entry { bool skip_buf0,skip_buf1; void *skb,*txwi; u16 wcid; };
struct mt76_queue {
    struct mt76_queue_regs *regs,host;
    u32 ndesc,hw_idx,flags,wed_regs,desc_dma,head,tail,queued;
    void *desc;
    struct entry *entry;
    int lock;
};
struct mt76_dev;
struct mt76_phy { struct mt76_dev *dev; struct mt76_queue *q_tx[1]; };
struct mt76_wcid { u32 phy_idx,idx,link_id,link_valid,sta,amsdu,flags,hw_key_idx; };
struct mt7996_sta;
struct mt7996_sta_link { struct mt76_wcid wcid; struct mt7996_sta *sta; bool connected; };
struct mt7996_vif_link { struct { int band_idx,idx; } mt76; };
struct mt7996_sta { u64 tx8_association, tx8_burst[8]; bool tx8_peer_changing,tx8_key_error; u16 tx_released_links; struct { bool valid; } neg_ttlm; u8 deflink_id,seclink_id,fw_mld_link_id,fw_sec_link_id; u16 tx8_emlsr_links; u32 tx8_pair; u8 conn_state; struct mt7996_sta_link *link[15]; };
struct mt7996_vif { u16 quiet_links,attlm_links,attlm_stop_links; int tx8_changing; struct mt7996_vif_link *link[15]; };
struct ieee80211_link_sta { u8 addr[6]; };
struct ieee80211_sta { struct mt7996_sta *drv_priv; u8 addr[6]; u16 valid_links,eml_cap; bool mlo; struct ieee80211_link_sta *link[15]; };
struct ieee80211_vif { struct mt7996_vif *drv_priv; int type; u16 valid_links,active_links,dormant_links,suspended_links; };
struct ieee80211_hw { struct mt7996_dev *dev; };
struct net_device_path_ctx { void *dev; u8 daddr[6]; u8 airoha_up; bool airoha_bind; };
/* This fixture deliberately uses unhinted paths. mlo.c and ppe_mlo.py
 * exercise the new bind policy and hardware callbacks, respectively. */
#define mt7996_tx8_mld_path(...) (__builtin_trap(), -ENODEV)
struct net_device_path { int type; void *dev; struct { u32 wdma_idx,wcid,queue,bss,amsdu; u8 mld_band; u64 mld_cookie; } mtk_wdma; };
struct mtk_wed_device { bool active; };
#define MT_MCUQ_FWDL 0
#define spin_lock_bh(l) assert(++*(l)==1)
#define spin_unlock_bh(l) assert(--*(l)==0)
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
struct airoha_npu { u32 *regmap; };
static int progress_error;
static int regmap_read(u32 *map, u32 addr, u32 *value) {
    assert(addr==0x30d0ac || addr==0x30d0bc);
    if(progress_error) return -EIO;
    *value=*map;
    return 0;
}
struct mt76_dev {
    struct { void *regs; struct airoha_npu *npu; } mmio;
    struct mt76_queue *q_mcu[1];
    struct mt76_phy *phys[3];
    struct mt76_wcid *wcid[2048];
    bool tx8_dual,active,ppe,closed;
    int tx8_ambiguous,tx8_stale,tx8_unavailable,tx8_bypass;
    struct { int paths; } tx8_band[3];
    struct { int txwi_size; } *drv;
};
struct mt7996_dev { struct mt76_dev mt76; bool npu_bypass_5g; struct mtk_wed_device wed; u32 npu_txd_addr[6]; };
#define mt7996_sta_link(s,i) ((s)->link[i])
#define mt7996_vif_link(d,v,i) ((v)->drv_priv->link[i])
static bool npu_bypass_5g_with_6g=true,tx8_shared_ppe=true;
static int syncs,flushes,peer_cleanups;
#define ETH_ALEN 6
#define NL80211_IFTYPE_AP 3
#define FLOW_OFFLOAD_DIR_MAX 2
#define FLOW_OFFLOAD_XMIT_DIRECT 2
#define ether_addr_copy(d,s) memcpy((d),(s),6)
#define ether_addr_equal_unaligned(a,b) ether_addr_equal(a,b)
struct net_device { int ifindex; };
struct wireless_dev { struct net_device *netdev; };
struct flow_offload_tuple {
    int xmit_type, iifidx;
    struct { int ifidx,hw_ifidx; u8 h_dest[6]; } out;
};
struct flow_offload { struct { struct flow_offload_tuple tuple; } tuplehash[2]; };
static struct net_device apdev={ .ifindex=83 };
static struct wireless_dev apwdev={ .netdev=&apdev };
static u64 next_cookie;
#define get_random_u64() (++next_cookie)
#define ieee80211_vif_to_wdev(v) (&apwdev)
static void nf_flow_table_cleanup_peer(struct net_device *dev, const u8 (*addrs)[6],unsigned count);
#include "driver.inc"

static struct mt7996_dev d;
static struct mt76_phy phys[3];
static struct mt76_queue q[2];
static struct entry entry[2][1024];
static struct airoha_npu_tx_dma_desc desc[2][1024];
static u32 bar[0x100000/4];

int init_queues(unsigned rev, unsigned *depth) {
    static typeof(*d.mt76.drv) drv={76};
    struct mt76_dev *m=&d.mt76;
    memset(&d,0,sizeof(d)); memset(q,0,sizeof(q));
    m->active=m->ppe=true; m->tx8_dual=rev==6;
    u32 id[3]={},irq[3]={};
    configure(&d,id,irq);
    assert(id[0]==(rev==6?18:21) && id[1]==(rev==6?21:18) && id[2]==19);
    assert(irq[0]==(rev==6?BIT(30):BIT(15)) && irq[1]==(rev==6?BIT(15):BIT(30)) && irq[2]==BIT(31));
    m->mmio.regs=bar; m->drv=&drv;
    for(int i=0;i<3;i++) {
        m->phys[i]=&phys[i]; phys[i].dev=m;
        phys[i].q_tx[0]=&q[!!i];
    }
    for(int i=0;i<2;i++) {
        struct mt76_queue *a=&q[i];
        a->flags=MT_NPU_Q_TX(i); a->wed_regs=0x30d0a0+16*i;
        a->hw_idx=id[i];
        a->regs=m->mmio.regs+(a->hw_idx==21?0xd8450:0xd4420);
        a->ndesc=(rev==5 && i)?512:1024;
        a->entry=entry[i]; a->desc=desc[i];
        mt76_dma_sync_idx(m,a);
        depth[i]=a->host.ring_size;
        depth[2+i]=a->regs->ring_size;
    }
    assert(!mt7996_npu_txd_init(&d,NULL));
    assert(bar[0xd4420/4]==0x83050000 && bar[0xd8450/4]==0x83070000);
    if (rev==6) {
        q[1].wed_regs=q[0].wed_regs;
        assert(mt7996_npu_txd_init(&d,NULL)==-EPROTO);
        q[1].wed_regs=0x30d0b0;
        q[1].ndesc=512;
        assert(mt7996_npu_txd_init(&d,NULL)==-EPROTO);
        q[1].ndesc=1024;
    }
    return 0;
}

/* Link IDs deliberately differ from band numbers. */
int route(unsigned rev, unsigned bands, int mlo, int band, unsigned fault, u32 *out) {
    const unsigned ids[]={7,2,5};
    struct mt7996_sta ms={0};
    struct mt7996_vif mv={0};
    struct ieee80211_sta sta={.drv_priv=&ms,.addr={2,0,0,0,0,255}};
    struct ieee80211_vif vif={.drv_priv=&mv};
    struct ieee80211_hw hw={&d};
    struct net_device_path path={0};
    struct net_device_path_ctx ctx={.dev=&d};
    struct ieee80211_link_sta peer[3]={0};
    struct mt7996_sta_link sl[3]={0};
    struct mt7996_vif_link vl[3]={0};
    struct mt76_dev *m=&d.mt76;
    d.npu_bypass_5g=(bands&6)==6;
    tx8_shared_ppe=fault!=8;
    ms.conn_state=CONN_STATE_PORT_SECURE;
    ms.tx8_pair=101|(102<<16); sta.mlo=mlo;
    ms.deflink_id=mlo?ids[__builtin_ctz(bands)]:0;
    /* The full three-link fixture uses 5/6 GHz as its only two TX WCIDs. */
    if (mlo && rev==6) {
        ms.deflink_id=ids[1];
        ms.seclink_id=ms.fw_sec_link_id=ids[2];
        ms.fw_mld_link_id=ids[1];
    }
    memset(m->wcid,0,sizeof(m->wcid));
    for(int i=0;i<3;i++) {
        if (!(bands&BIT(i)) || (!mlo && i!=band)) continue;
        int id=mlo?ids[i]:0;
        if(mlo) sta.valid_links|=BIT(id);
        sta.link[id]=&peer[i]; peer[i].addr[0]=2; peer[i].addr[5]=i+10;
        vl[i].mt76.band_idx=i; vl[i].mt76.idx=12+i;
        mv.link[id]=&vl[i]; ms.link[id]=&sl[i];
        sl[i].sta=&ms; sl[i].connected=true;
        sl[i].wcid=(struct mt76_wcid){i,100+i,id,mlo,1,0};
        m->wcid[100+i]=&sl[i].wcid;
    }
    vif.active_links=vif.valid_links=sta.valid_links;
    memcpy(ctx.daddr,mlo && fault!=1?peer[band].addr:sta.addr,6);
    if(fault==2) vif.active_links&=~BIT(ids[band]);
    if(fault==3) sl[band].connected=false;
    if(fault==4) vl[band].mt76.band_idx=(band+1)%3;
    if(fault==5) m->wcid[100+band]=NULL;
    if(fault==6) m->closed=true;
    if(fault==7) mv.tx8_changing=1;
    if(fault==9) ctx.daddr[5]=99;
    if(fault==10) sl[band].wcid.idx=2048;
    if(fault==11) m->ppe=false;
    if(fault==12) memcpy(peer[band==1?2:1].addr,ctx.daddr,6);
    if(fault==13) phys[band].q_tx[0]->wed_regs^=0x10;
    if(fault==14) phys[band].q_tx[0]->flags^=1;
    if(fault==15) sl[band].wcid.link_id=12;
    if(fault==16) sl[band].wcid.link_valid=false;
    if(fault==17) sl[band].wcid.flags=BIT(MT_WCID_FLAG_PS);
    if(fault==18) ms.tx8_emlsr_links=sta.valid_links;
    if(fault==19) sta.eml_cap=IEEE80211_EML_CAP_EMLSR_SUPP;
    if(fault==20) ms.tx8_pair=100|(100<<16);
    if(fault==21) ms.conn_state=1;
    if(fault==23) ms.tx8_peer_changing=true;
    if(fault==24) ms.tx8_key_error=true;
    if(fault==25) sl[band].wcid.hw_key_idx=0xff;
    if(fault==22) {
        sl[band].wcid.idx=944;
        m->wcid[944]=&sl[band].wcid;
    }
    int rc=rev==5 ? baseline_forward(&hw,&vif,&sta,&ctx,&path) :
                   mt7996_net_fill_forward_path(&hw,&vif,&sta,&ctx,&path);
    if(fault==13) phys[band].q_tx[0]->wed_regs^=0x10;
    if(fault==14) phys[band].q_tx[0]->flags^=1;
    m->ppe=true; m->closed=false;
    if(rc) {
        assert(ctx.dev==&d && !path.type);
        return rc;
    }
    assert(!ctx.dev && path.dev==&d && path.type==DEV_PATH_MTK_WDMA);
    out[0]=path.mtk_wdma.wdma_idx; out[1]=path.mtk_wdma.wcid; out[2]=path.mtk_wdma.bss;
    return 0;
}

static void nf_flow_table_cleanup_peer(struct net_device *dev, const u8 (*addrs)[6],unsigned count) {
    struct nf_flow_peer peer={.dev=dev,.addrs=addrs,.count=count};
    assert(dev==&apdev && count==4);
    assert(addrs[0][5]==9 && addrs[1][5]==10 && addrs[2][5]==11 && addrs[3][5]==12);
    for(int i=0;i<2;i++) {
        struct flow_offload flow={0};
        struct flow_offload_tuple *dir=&flow.tuplehash[i].tuple;
        struct flow_offload_tuple *rev=&flow.tuplehash[!i].tuple;
        dir->xmit_type=rev->xmit_type=FLOW_OFFLOAD_XMIT_DIRECT;
        rev->iifidx=dev->ifindex;
        for(unsigned j=0;j<count;j++) {
            ether_addr_copy(dir->out.h_dest,addrs[j]);
            dir->out.hw_ifidx=85;
            assert(!nf_flow_peer_matches(&flow,&peer)); /* same MAC, other AP */
            dir->out.hw_ifidx=dev->ifindex;
            assert(nf_flow_peer_matches(&flow,&peer));
            dir->out.h_dest[5]=55;
            assert(!nf_flow_peer_matches(&flow,&peer)); /* other station */
        }
        dir->xmit_type=0;
        assert(nf_flow_peer_matches(&flow,&peer));
        rev->iifidx=81;
        assert(!nf_flow_peer_matches(&flow,&peer));
    }
    peer_cleanups++;
}

int peer_transition(void) {
    struct mt7996_sta ms={.tx8_association=42,.tx8_burst={1,2,3,4,5,6,7,8}};
    struct ieee80211_sta sta={.drv_priv=&ms,.mlo=true,.addr={2,0,0,0,0,9}};
    struct ieee80211_vif vif={.type=NL80211_IFTYPE_AP};
    struct ieee80211_link_sta links[3]={0};
    for(int i=0;i<3;i++) {
        links[i].addr[0]=2; links[i].addr[5]=i+10;
        sta.link[1+i*6]=&links[i];
    }
    syncs=flushes=peer_cleanups=0;
    next_cookie=42;
    mt7996_tx8_peer_transition(&d,&vif,&sta,true);
    assert(ms.tx8_peer_changing && ms.tx8_association==43 && syncs==1 && !flushes && peer_cleanups==1);
    for(int i=0;i<8;i++) assert(!ms.tx8_burst[i]);
    mt7996_tx8_peer_transition(&d,&vif,&sta,false);
    assert(!ms.tx8_peer_changing && !flushes && peer_cleanups==2);
    ms.tx8_association=0;
    mt7996_tx8_peer_transition(&d,&vif,&sta,true);
    mt7996_tx8_peer_transition(&d,&vif,&sta,false);
    return !ms.tx8_association && !ms.tx8_peer_changing && !flushes && peer_cleanups==4;
}

int transition(void) {
    struct mt7996_vif v={0};
    struct ieee80211_vif vif={.drv_priv=&v};
    syncs=flushes=0;
    mt7996_tx8_transition(&d,&vif,true);
    assert(v.tx8_changing==1 && syncs==1 && flushes==1);
    mt7996_tx8_transition(&d,&vif,false);
    return !v.tx8_changing && flushes==2;
}

int publish(int band, u32 index, u32 queued, u32 owned, u32 length, u32 addr, u8 *payload, void *output) {
    struct mt76_queue *a=phys[band].q_tx[0];
    struct mt76_txwi_cache t={.npu_dma_len=length,.npu_dma_addr=addr};
    a->head=index; a->queued=queued;
    assert(index<a->ndesc);
    assert(!(desc[!!band][index].ctrl & 1));
    if (owned) {
        desc[!!band][index].ctrl=1;
        assert(!mt76_dma_npu_tx_slot_ready(a));
        desc[!!band][index].ctrl=0;
        return -ENOSPC;
    }
    if(!mt76_dma_npu_tx_slot_ready(a)) return -ENOSPC;
    memcpy(t.txwi,payload,76);
    int ret=mt76_npu_dma_add_buf(&phys[band],a,&t);
    assert(ret==(int)index && a->head==(index+1)%a->ndesc && a->queued==queued+1);
    memcpy(output,&desc[!!band][index],208);
    return ret;
}

/* Called only for slots through the guest's published consumer cursor. */
u32 cleanup(unsigned group, unsigned index, u32 ctrl) {
    assert(group < 2 && index < q[group].ndesc);
    assert(desc[group][index].ctrl == ctrl && (ctrl & 1));
    mt76_npu_txdesc_cleanup(&q[group],index);
    return desc[group][index].ctrl;
}

/* A failed DMA index read must never let cleanup free outstanding slots.
 * Check each position relative to a wrapped and unwrapped tail.
 */
int progress_windows(void) {
    const u32 depths[]={0,1,5,512,1019};
    struct mt76_dev dev={.tx8_dual=true};
    struct mt76_queue queue={.ndesc=1024};
    u32 index;
    struct airoha_npu npu={.regmap=&index};
    int cases=0;

    for (u32 group=0;group<2;group++) {
        queue.flags=MT_NPU_Q_TX(group);
        queue.wed_regs=0x30d0a0+group*16;
        for (u32 tail=0;tail<1024;tail++) {
            queue.tail=tail;
            for (int k=0;k<ARRAY_SIZE(depths);k++) {
                queue.queued=depths[k];
                queue.head=(tail+depths[k])%1024;
                dev.mmio.npu=NULL;
                assert(mt76_dma_tx_cleanup_last(&dev,&queue)==tail);
                dev.mmio.npu=&npu;
                progress_error=1;
                assert(mt76_dma_tx_cleanup_last(&dev,&queue)==tail);
                progress_error=0;
                index=~0u;
                assert(mt76_dma_tx_cleanup_last(&dev,&queue)==tail);
                for (index=0;index<=1024;index++) {
                    u32 distance=(index+1024-tail)%1024;
                    u32 expected=index<1024 && distance<=depths[k] ? index : tail;
                    assert(mt76_dma_tx_cleanup_last(&dev,&queue)==expected);
                    cases++;
                }
            }
        }
    }
    return cases;
}
