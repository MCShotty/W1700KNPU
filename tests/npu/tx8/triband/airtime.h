/* SPDX-License-Identifier: GPL-2.0-only */
/* Real RX parser, type declarations, mapping and polling. Only kernel services
 * and radio replies are modeled. Link 1 and link 2 share a default station.
 */
#define READ_ONCE(x) (x)
#define MT_WCID_FLAG_PS 0
#define CONN_STATE_PORT_SECURE 2
static u8 tx8_latency_tids=0xf9;
static int queued_signal;
struct mt7996_sta { u32 tx8_pair; int conn_state; bool tx8_peer_changing; u32 airtime_seq; u64 airtime_tx[4],airtime_rx[4]; };
struct ieee80211_sta { u64 tx[8], rx[8]; struct mt7996_sta drv_priv[1]; };
struct mt7996_sta_link;
struct mt76_wcid {
    struct ieee80211_sta *sta;
    unsigned phy_idx, rate, idx, flags; bool link_valid;
    struct {u64 tx_bytes, rx_bytes, tx_packets, rx_packets;} stats;
};
static struct ieee80211_sta sta;
struct mt7996_sta_link {
    struct mt76_wcid wcid;
    struct mt7996_sta *sta;
    u64 airtime_tx,airtime_rx,tx8_signal;
    bool connected;
};
static void mt76_wcid_add_poll(struct mt76_dev *d, struct mt76_wcid *wcid) {
    assert(in_rcu && d->tx8_dual && wcid->idx==1);
    queued_signal++;
}
static struct mt7996_sta_link links[] = {
    {.wcid={.sta=&sta,.phy_idx=1}}, {.wcid={.sta=&sta,.phy_idx=2}},
    {.wcid={.phy_idx=1}}, {.wcid={.sta=&sta,.phy_idx=3}}
};
static unsigned requests[UNI_ALL_STA_MAX_NUM];
static bool failed_pull;
static struct mt76_wcid *lookup(u16 idx)
{
    assert(in_rcu);
    return idx < ARRAY_SIZE(links) ? &links[idx].wcid : NULL;
}
static int mt7996_mcu_get_all_sta_info(struct mt7996_phy *phy, u16 tag)
{
    requests[tag]++;
    return tag == UNI_ALL_STA_TXRX_ADM_STAT ? -EIO : 0;
}
static void ieee80211_sta_register_airtime(struct ieee80211_sta *sta,u8 tid,u32 tx,u32 rx)
{
    assert(in_rcu && tid < 8);
    sta->tx[tid] += tx;
    sta->rx[tid] += rx;
}
#define rcu_read_lock() do { assert(!in_rcu); in_rcu=true; } while (0)
#define rcu_read_unlock() do { assert(in_rcu); in_rcu=false; } while (0)
#define mt76_wcid_ptr(dev,i) lookup(i)
#define wcid_to_sta(w) ((w) ? (w)->sta : NULL)
#define mt7996_mcu_update_tx_rate(dev,w,r) ((void)0)
#define container_of(p,t,f) ((t *)((char *)(p)-offsetof(t,f)))
#define div_u64(x,y) ((x)/(y))
#define U32_MAX UINT32_MAX
#define atomic_inc_return(p) (++*(p))
#define atomic_set(p,n) (*(p)=(n))
#define mt7996_mac_sta_airtime_clear(d) ((d)->airtime.missed=0)
#define mt7996_mac_sta_poll(d) ((void)0)
#define MT7996_AIRTIME_MISSED_MAX 4
#define MT7996_ADM_STAT_PER_EVENT 40
#define MT7996_ADM_STAT_EXT_PER_EVENT 25
#define dev_err(...) abort()
#define mtk_wed_device_active(p) (*(p))
#define sk_buff rx_packet
struct rx_packet {u8 *data; size_t len;};
#define pskb_may_pull(skb,n) (!failed_pull && (n) <= (skb)->len)
#define skb_pull(skb,n) do { (skb)->data += (n); (skb)->len -= (n); } while (0)
#define le16_to_cpu(x) (x)
#define le32_to_cpu(x) (x)
/* Model clear-on-read MIB words. Key by register name and PHY, without
 * inventing a mapping of aggregates onto ACs. */
static unsigned mib_reads[3][5];
static u32 read_mib(const char *name, unsigned band)
{
    static const char *reg[]={"MT_MIB_TSCR3(band_idx)", "MT_MIB_TSCR4(band_idx)",
        "MT_MIB_RSCR31(band_idx)", "MT_MIB_RSCR28(band_idx)", "MT_MIB_RSCR1(band_idx)"};
    static const u32 value[]={3000000000U,2700000000U,100,UINT32_MAX,3};
    for(unsigned i=0;i<ARRAY_SIZE(reg);i++)
        if(!strcmp(name,reg[i])) {
            mib_reads[band][i]++;
            return value[i] - (i==3 ? band : 0);
        }
    return 0;
}
struct seq_file {struct mt7996_dev *private; char text[256];};
#define seq_printf(f,...) snprintf((f)->text+strlen((f)->text),sizeof((f)->text)-strlen((f)->text),__VA_ARGS__)
#define mutex_lock(m) ((void)0)
#define mutex_unlock(m) ((void)0)
#define FIELD_GET(m,x) (x)
#define mt76_rr(dev,reg) read_mib(#reg,band_idx)
#define mul_u64_u64_div_u64(a,b,d) ((u64)((__uint128_t)(a)*(b)/(d)))
#include "counters.inc"
#undef sk_buff

static void check_mib(struct mt7996_phy *phy)
{
    struct mt7996_dev *dev=phy->dev;
    struct seq_file f={.private=dev};
    u32 per;
    assert(!mt7996_tx8_per(0,0,&per) && !mt7996_tx8_per(9,10,&per));
    assert(mt7996_tx8_per(100000000,99000000,&per) && per==1);
    for(unsigned i=0;i<3;i++){
        struct mt7996_tx8_counters *c=&dev->tx8_hw[i];
        mt7996_mac_update_stats(&phy[i]);
        mt7996_mac_update_stats(&phy[i]);
        assert(c->tx_attempts==6000000000ULL && c->tx_success==5400000000ULL);
        assert(mt7996_tx8_per(c->tx_attempts,c->tx_success,&per) && per==10);
        assert(c->fcs_errors==6 && c->rx_mpdu==200 && c->rx_ampdu_bytes==2ULL*(UINT32_MAX-i));
        assert(phy[i].mib.rx_ampdu_bytes_cnt==(u32)c->rx_ampdu_bytes && !c->pending_air);
    }
    assert(!mt7996_band_bytes_show(&f,NULL));
    assert(!strcmp(f.text,"Phy band 0\nrx_ampdu_bytes: 8589934590\n"
                          "Phy band 1\nrx_ampdu_bytes: 8589934588\n"
                          "Phy band 2\nrx_ampdu_bytes: 8589934586\n"));
    for(unsigned i=0;i<3;i++)
        for(unsigned j=0;j<5;j++) assert(mib_reads[i][j]==2);
}

static void sample(struct mt7996_phy *p,unsigned n,unsigned expected);
static void check_packet(unsigned bss,unsigned be);
static void check_counters(struct mt7996_phy *phy)
{
    struct mt7996_phy *p = &phy[1];
    struct mt7996_dev *d = p->dev;
    struct mt7996_tx8_counters *c = &d->tx8_hw[1];
    struct mt7996_tx8_wmm *w = &d->tx8_wmm[1];
    u8 buf[256] = {};
    size_t head = sizeof(struct mt7996_mcu_rxd);
    struct mt7996_mcu_all_sta_info_event *r = (void *)(buf + head);
    size_t base = sizeof(*r), size = base + sizeof(r->airtime[0]);
    assert(head == 44 && base == 16 && size == 52 && UNI_ALL_STA_TXRX_AIR_TIME == 3);
#define RX(n) do { struct rx_packet pkt = {buf,(n)}; \
    mt7996_mcu_rx_all_sta_info_event(d,&pkt); assert(!in_rcu); } while (0)
    for(int i=0;i<3;i++) mt7996_tx8_poll_counters(&phy[i]);
    assert(requests[3] == 1 && !requests[2] && !requests[6]);
    tx8_mcu_counters=true;
    phy[0].mt76->state=BIT(MT76_RESET);
    for(int i=0;i<3;i++) mt7996_tx8_poll_counters(&phy[i]);
    assert(requests[3]==2 && requests[2]==1 && requests[6]==1 && d->tx8_poll_errors==1);
    d->mt76.closed=true;
    mt7996_tx8_poll_counters(p);
    assert(requests[3]==2);
    d->mt76.closed=false;
    phy[0].mt76->state=1;

    r->tag=3; r->len=size-4; r->sta_num=1;
    r->airtime[0].tx[2]=100000;
    for(size_t i=0;i<head+size;i++) RX(i);
    failed_pull=true; RX(head+size); failed_pull=false;
    r->len=0; RX(head+size);
    r->len=size-5; RX(head+size);
    r->len=size-4; r->sta_num=2; RX(head+size);
    r->sta_num=1; r->airtime[0].rx[3]=UINT32_MAX; RX(head+size);
    assert(d->tx8_bad_event==head+size+5 && !c->airtime_rows && !sta.tx[4]);
    r->airtime[0].rx[3]=12;
    for(int i=2;i<5;i++) { r->airtime[0].wlan_idx=i; RX(head+size); }
    r->airtime[0].wlan_idx=0;
    p->mt76->state |= BIT(MT76_RESET); RX(head+size); p->mt76->state=1;
    assert(d->tx8_no_station==4 && !c->pending_air);
    r->airtime[0].tx[0]=4;
    r->airtime[0].tx[1]=200000;
    r->airtime[0].tx[2]=99996;
    r->airtime[0].tx[3]=0;
    r->airtime[1].wlan_idx=1;
    links[1].wcid.link_valid=true;
    links[1].wcid.idx=1;
    links[1].sta=sta.drv_priv;
    links[1].connected=true;
    sta.drv_priv->tx8_pair=1 | (9<<16);
    sta.drv_priv->conn_state=CONN_STATE_PORT_SECURE;
    r->airtime[1].tx[3]=9;
    r->sta_num=2; r->len=size+36-4; RX(head+size+36);
    assert(c->airtime_rows==1 && d->tx8_hw[2].airtime_rows==1);
    assert(queued_signal==1);
    links[1].tx8_signal=((u64)jiffies<<8)|57;
    assert(!mt7996_tx8_poll_signal(&links[1]));
    links[1].tx8_signal=((u64)(jiffies-HZ)<<8)|57;
    assert(mt7996_tx8_poll_signal(&links[1]));
    links[1].wcid.flags=BIT(MT_WCID_FLAG_PS);
    assert(!mt7996_tx8_poll_signal(&links[1]));
    links[1].wcid.flags=0;
    sta.drv_priv->tx8_pair=2|(3<<16);
    assert(!mt7996_tx8_poll_signal(&links[1]));
    sta.drv_priv->tx8_pair=1|(9<<16);
    sta.drv_priv->tx8_peer_changing=true;
    assert(!mt7996_tx8_poll_signal(&links[1]));
    sta.drv_priv->tx8_peer_changing=false;
    tx8_latency_tids=0;
    assert(!mt7996_tx8_poll_signal(&links[1]));
    tx8_latency_tids=0xf9;
    /* MIB counters tick every 1.024 us, with rounding per AC. */
    assert(links[0].airtime_tx==307199 && links[1].airtime_tx==9);
    assert(!c->tx_us[0] && c->tx_us[1]==102395 && c->tx_us[2]==204800 && c->tx_us[3]==4);
    assert(sta.tx[0]==204800 && sta.tx[4]==102395 && sta.tx[1]==4 && sta.tx[6]==9);
    assert(sta.rx[6]==12 && c->rx_us[0]==12 && d->tx8_hw[2].tx_us[0]==9);
    sample(p,0,1); check_packet(15,0);
    assert(w->air_limit && w->sample_us==102399);
    sample(p,0,1); check_packet(15,31);
    r->sta_num=1; r->len=size-4;
    r->airtime[0].tx[0]=0; r->airtime[0].tx[2]=0; r->airtime[0].rx[3]=300000;
    RX(head+size); sample(p,200,0); assert(!w->sample_us);
    r->airtime[0].tx[2]=97656; RX(head+size); sample(p,200,0);
    assert(!w->air_limit && w->sample_us==99999);
    r->airtime[0].tx[2]=100000; RX(head+size); jiffies+=HZ+1;
    sample(p,0,0); assert(!w->sample_us);
    RX(head+size); jiffies+=HZ+1; r->airtime[0].tx[2]=1; RX(head+size);
    sample(p,0,0); assert(w->sample_us==1);
    jiffies=UINT32_MAX-1; r->airtime[0].tx[2]=600000;
    RX(head+size); jiffies+=3; RX(head+size);
    sample(p,0,0); assert(!w->sample_us);
    tx8_airtime_us=0; RX(head+size); sample(p,0,0); assert(!c->pending_air);
    tx8_airtime_us=100000;
    r->tag=2; r->adm_stat[0].tx_bytes[0]=UINT32_MAX; r->adm_stat[0].rx_bytes[2]=43;
    RX(head+size); RX(head+size);
    assert(c->tx_bytes[0]==2ULL*UINT32_MAX && c->rx_bytes[2]==86 && c->byte_rows==2);
    r->tag=6; r->len=base+sizeof(r->msdu_cnt[0])-4;
    r->msdu_cnt[0].tx_msdu_cnt=301; r->msdu_cnt[0].rx_msdu_cnt=302;
    RX(head+base+12); tx8_mcu_counters=false; RX(head+base+12);
    assert(c->msdu_rows==1 && c->tx_msdu==301 && c->rx_msdu==302);
    assert(!links[0].wcid.stats.tx_bytes && !links[0].wcid.stats.rx_bytes &&
           !links[0].wcid.stats.tx_packets && !links[0].wcid.stats.rx_packets);
    sample(p,0,0);
    d->mt76.tx8_dual=false; RX(head+base+12); d->mt76.tx8_dual=true;
    assert(links[0].wcid.stats.tx_packets==301 && links[0].wcid.stats.rx_packets==302);
#undef RX
}
