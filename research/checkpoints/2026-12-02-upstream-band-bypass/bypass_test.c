/* Linux services are modeled. The tested driver functions are included verbatim. */
#include <assert.h>
#include <stdbool.h>
#include <errno.h>
#include <stdio.h>

typedef unsigned char u8;
enum { MT_BAND1 = 1, MT_BAND2 = 2, MT7996_WTBL_STA = 512, DEV_PATH_MTK_WDMA = 7 };
enum { IEEE80211_IFACE_ITER_NORMAL = 0, SUPPORTS_AMSDU_IN_AMPDU = 1 };
struct net_device { unsigned calls; };
struct wireless_dev { struct net_device *netdev; };
struct ieee80211_vif { struct wireless_dev *wdev; };
struct mt76_phy { unsigned num_sta; };
struct ieee80211_hw { struct mt7996_dev *priv; };
struct mt76_dev { int mutex; struct mt76_phy *phys[3]; struct ieee80211_hw *hw; bool npu, chip; };
struct mt7996_dev { struct mt76_dev mt76; bool npu_bypass_5g; };
struct mt7996_sta_link { struct { bool sta, amsdu; unsigned idx, phy_idx; } wcid; };
struct mt7996_sta { int deflink_id; };
struct ieee80211_sta { struct mt7996_sta *drv_priv; };
struct mt7996_vif_link { struct { unsigned idx, band_idx; } mt76; };
struct mtk_wed_device { bool active; unsigned wdma_idx; };
struct net_device_path_ctx { struct net_device *dev; };
struct net_device_path { int type; struct net_device *dev; struct { unsigned wdma_idx,bss,queue,wcid,amsdu; } mtk_wdma; };

static struct mt7996_dev dev;
static struct net_device net[3];
static struct wireless_dev wd[4];
static struct ieee80211_vif vif[5];
static struct mt7996_sta_link station = { { true, true, 17, 0 } };
static struct mt7996_vif_link vl = { { 11, 2 } };
static struct mtk_wed_device test_wed = { false, 9 };
static bool have_sta = true, have_link = true;
static unsigned scans, writes, reads, topology, forwards;
#define READ_ONCE(v) (reads++, (v))
#define WRITE_ONCE(v,newvalue) (writes++, (v) = (newvalue))
#define IS_ENABLED(v) (v)
#define mutex_lock(m) do { assert(!*(m)); *(m) = 1; } while (0)
#define mutex_unlock(m) do { assert(*(m)); *(m) = 0; } while (0)
#define ieee80211_vif_to_wdev(v) ((v)->wdev)
#define mt7996_hw_dev(h) ((h)->priv)
#define mt7996_vif_link(...) (have_link ? &vl : NULL)
#define mt7996_sta_link(ms,id) ((void)(ms), have_sta ? &station : NULL)
#define mt7996_sta_wed(d,s) (&test_wed)
#define mtk_wed_device_active(w) ((w)->active)
#define mt76_npu_device_active(d) ((d)->npu)
#define is_mt7996(d) ((d)->chip)
#define ieee80211_hw_check(h,k) (true)
#define mtk_wed_is_amsdu_supported(w) ((w)->active)

static void nf_flow_table_cleanup(struct net_device *n) { assert(!dev.mt76.mutex); n->calls++; }
static void ieee80211_iterate_interfaces(struct ieee80211_hw *hw, int flags,
                                         void (*visit)(void *, u8 *, struct ieee80211_vif *), void *data)
{
    assert(hw == dev.mt76.hw && flags == IEEE80211_IFACE_ITER_NORMAL && !dev.mt76.mutex);
    scans++;
    for (unsigned i = 0; i < 5; i++) visit(data, NULL, vif + i);
}

#include "carrier.inc"

int main(void)
{
    struct ieee80211_hw hw = { &dev };
    struct mt7996_sta ms = { 0 };
    struct ieee80211_sta st = { &ms };
    struct mt76_phy phys[2];
    assert(npu_bypass_5g_with_6g);
    dev.mt76.hw = &hw;
    for (unsigned i=0; i<4; i++) {
        vif[i].wdev = wd+i;
        wd[i].netdev = i<3 ? &net[i] : NULL;
    }
    for (unsigned bits=0; bits<64; bits++) {
        bool enabled = bits&1, prior = bits&2;
        dev.mt76.phys[1] = bits&4 ? &phys[0] : NULL;
        dev.mt76.phys[2] = bits&8 ? &phys[1] : NULL;
        phys[0].num_sta = !!(bits&16); phys[1].num_sta = !!(bits&32);
        bool next = enabled ? (bits&60)==60 : prior;
        unsigned changed = prior != next;
        npu_bypass_5g_with_6g = enabled; dev.npu_bypass_5g = prior;
        scans = writes = reads = 0;
        for (unsigned i=0; i<3; i++) net[i].calls=0;
        mt7996_npu_bypass_check(&dev);
        mt7996_npu_bypass_check(&dev);
        assert(dev.npu_bypass_5g == next && !dev.mt76.mutex && writes == changed);
        assert(reads == (enabled ? 2u : 0u));
        assert(scans == changed * CONFIG_NF_FLOW_TABLE);
        for (unsigned i=0; i<3; i++) assert(net[i].calls == scans);
        topology++;
    }
    for (unsigned bits=0; bits<32; bits++) for (unsigned band=0; band<=2; band++) {
        dev.mt76.chip = bits&1; dev.mt76.npu = bits&2; test_wed.active = bits&4;
#ifndef CONFIG_NET_MEDIATEK_SOC_WED
        if (test_wed.active) continue;
#endif
        npu_bypass_5g_with_6g = bits&8; dev.npu_bypass_5g = bits&16;
        station.wcid.phy_idx = band;
        bool fallback = !test_wed.active && (!dev.mt76.npu ||
            (dev.mt76.chip && npu_bypass_5g_with_6g && dev.npu_bypass_5g && band == 1));
        struct net_device_path_ctx ctx = { &net[0] };
        struct net_device_path path = { 0 };
        int ret = mt7996_net_fill_forward_path(&hw, &vif[0], &st, &ctx, &path);
        assert(ret == (fallback ? -ENODEV : 0));
        if (fallback) assert(ctx.dev == net && path.type == 0);
        else {
            unsigned idx = test_wed.active ? 9 : dev.mt76.chip && dev.mt76.npu && band==2 ? 1 : vl.mt76.band_idx;
            assert(!ctx.dev && path.dev == net && path.type == DEV_PATH_MTK_WDMA);
            assert(path.mtk_wdma.wdma_idx == idx && path.mtk_wdma.wcid == station.wcid.idx);
        }
        forwards++;
    }
    for (unsigned fault=0; fault<4; fault++) {
        have_link=fault!=0; have_sta=fault!=1; station.wcid.sta=fault!=2;
        station.wcid.idx=fault==3 ? MT7996_WTBL_STA+1 : 17;
        struct net_device_path_ctx ctx = { net };
        struct net_device_path path = { 0 };
        assert(mt7996_net_fill_forward_path(&hw,&vif[0],&st,&ctx,&path) == -EIO && ctx.dev == net && !path.type);
    }
    printf("%u %u 4\n", topology, forwards);
    return 0;
}
