/* SPDX-License-Identifier: GPL-2.0-only */
/* Actual mt76 functions are inserted below by enqueue.py. No networking or device I/O. */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t dma_addr_t;
#define U32_MAX UINT32_MAX
#define ARRAY_SIZE(a) (sizeof(a) / sizeof(*(a)))
#define FIELD_MAX(m) ((m) >> __builtin_ctz(m))
#define FIELD_PREP(m, v) (((u32)(v) << __builtin_ctz(m)) & (m))
#define lower_32_bits(v) ((u32)(v))
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define READ_ONCE(x) (*(volatile typeof(x) *)&(x))
#define WRITE_ONCE(x, v) write_ctrl(&(x), (v))
#define unlikely(x) (x)
#define DMA_TO_DEVICE 1
#define MT76_RESET 0
#define MT_DRV_TX_ALIGNED4_SKBS 1
#define skb_walk_frags(s, i) for ((i) = (s)->frags; (i); (i) = (i)->next)

enum mt76_txq_id { TXQ };
struct ieee80211_hw { int unused; };
struct mt76_wcid { int unused; };
struct ieee80211_sta { int unused; };
struct sk_buff { struct sk_buff *prev, *next, *frags; void *data; unsigned len, headlen; };
struct ieee80211_tx_status { struct ieee80211_sta *sta; struct sk_buff *skb; };
struct mt76_queue_buf { dma_addr_t addr; u16 len; };
struct mt76_tx_info { struct sk_buff *skb; struct mt76_queue_buf buf[32]; int nbuf, info; };
struct mt76_txwi_cache { int phy_idx, qid; dma_addr_t dma_addr; struct sk_buff *skb; u16 npu_dma_len; u32 npu_dma_addr; };
struct mt76_queue_entry { bool skip_buf0, skip_buf1; void *txwi, *skb; u16 wcid; };
struct mt76_queue { struct mt76_queue_entry *entry; void *desc; int ndesc, queued; u16 head; bool npu; };
struct mt76_dev;
struct driver { unsigned drv_flags, txwi_size; int (*tx_prepare_skb)(struct mt76_dev *, u8 *,
    enum mt76_txq_id, struct mt76_wcid *, struct ieee80211_sta *, struct mt76_tx_info *); };
struct mt76_dev { void *dma_dev; struct driver *drv; int rx_lock; };
struct mt76_phy { struct mt76_dev *dev; unsigned long state; int band_idx; };

/* ACTUAL_FORMAT */
static struct airoha_npu_tx_dma_desc desc[1024];
static struct mt76_queue_entry entries[1024];
static struct mt76_queue q;
static struct mt76_dev dev;
static struct driver drv;
static struct mt76_phy phy;
static struct sk_buff skb, frag;
static struct mt76_txwi_cache t;
static struct ieee80211_hw hw;
static u8 txwi[256];
static dma_addr_t payload;
static bool active, map_error, nonlinear_fail, cpu, synced, barrier, published, locked;
static unsigned maps, unmaps, gets, puts_txwi, prepared, statuses, slot, linear, generic, cases;
static int gate_err, prepare_err;
static bool mt76_queue_is_npu_tx(struct mt76_queue *queue) { return queue->npu; }
static bool mt76_npu_device_active(struct mt76_dev *d) { return active; }
static int mt76_npu_io_admit(struct mt76_dev *d) { return gate_err; }
static bool test_bit(int b, unsigned long *p) { return !!(*p & (1ul << b)); }
static int skb_linearize(struct sk_buff *s) {
    ++linear; if (nonlinear_fail) return -ENOMEM;
    s->headlen = s->len; s->frags = NULL; return 0;
}
static struct mt76_txwi_cache *mt76_get_txwi(struct mt76_dev *d) { ++gets; return &t; }
static void mt76_put_txwi(struct mt76_dev *d, struct mt76_txwi_cache *p) { assert(p == &t); ++puts_txwi; }
static u8 *mt76_get_txwi_ptr(struct mt76_dev *d, struct mt76_txwi_cache *p) { assert(p == &t); return txwi; }
static void mt76_insert_hdr_pad(struct sk_buff *s) { s->headlen += 2; s->len += 2; }
static int skb_headlen(struct sk_buff *s) { return s->headlen; }
static dma_addr_t dma_map_single(void *d, void *p, int len, int dir) {
    assert(d == &dev && len > 0 && dir == DMA_TO_DEVICE); return payload + 0x4000 * maps++;
}
static int dma_mapping_error(void *d, dma_addr_t a) { return map_error; }
static void dma_unmap_single(void *d, dma_addr_t a, int len, int dir) {
    assert(!map_error && a == payload && len == (int)skb.headlen); ++unmaps;
}
static void dma_sync_single_for_cpu(void *d, dma_addr_t a, int len, int dir) { assert(a == t.dma_addr); cpu = true; }
static void dma_sync_single_for_device(void *d, dma_addr_t a, int len, int dir) {
    assert(cpu && a == t.dma_addr && len == (int)drv.txwi_size);
    if (q.npu && !prepare_err) assert(!memcmp(desc[slot].txwi, txwi, min_t(u16, len, NPU_TXWI_LEN)));
    cpu = false; synced = true;
}
static void dma_wmb(void) {
    assert(q.npu && synced && !cpu && !published && desc[slot].addr == (u32)payload);
    assert(entries[slot].skip_buf0 && entries[slot].skip_buf1 && entries[slot].wcid == 0xffff);
    barrier = true;
}
static void write_ctrl(u32 *p, u32 v) {
    assert(p == &desc[slot].ctrl);
    if (v & 1) { assert(barrier && !published); published = true; }
    *p = v;
}
static void spin_lock_bh(int *p) { assert(!locked); locked = true; }
static void spin_unlock_bh(int *p) { assert(locked); locked = false; }
static struct ieee80211_hw *mt76_tx_status_get_hw(struct mt76_dev *d, struct sk_buff *s) { return &hw; }
static void ieee80211_tx_status_ext(struct ieee80211_hw *h, struct ieee80211_tx_status *s) {
    assert(locked && s->skb == &skb); ++statuses;
}
static int prep(struct mt76_dev *d, u8 *buf, enum mt76_txq_id id, struct mt76_wcid *wc,
                struct ieee80211_sta *sta, struct mt76_tx_info *info) {
    assert(cpu && !statuses && (!q.npu || (maps == 1 && info->nbuf == 2)));
    ++prepared; memset(txwi, 0x71, sizeof(txwi)); return prepare_err;
}
static int mt76_dma_add_buf(struct mt76_dev *d, struct mt76_queue *queue, struct mt76_queue_buf *buf,
                            int n, int info, struct sk_buff *s, struct mt76_txwi_cache *p) {
    assert(!q.npu && prepared && synced && buf[1].addr == payload); ++generic; return 77;
}

/* ACTUAL_TX */

static void reset(int size, unsigned head, int queued, bool npu) {
    memset(desc, 0, sizeof(desc)); memset(entries, 0, sizeof(entries)); memset(txwi, 0, sizeof(txwi));
    q = (struct mt76_queue){.ndesc=size, .head=head, .queued=queued, .npu=npu, .desc=desc, .entry=entries};
    drv = (struct driver){.tx_prepare_skb=prep, .txwi_size=64};
    dev = (struct mt76_dev){.drv=&drv, .dma_dev=&dev}; phy = (struct mt76_phy){.dev=&dev};
    t.dma_addr = 0x8070; skb = (struct sk_buff){.len=1500, .headlen=1500};
    slot = head; active = npu; payload = 0x4080;
    if (head < ARRAY_SIZE(desc)) desc[head].rsv = UINT64_C(0x5960318558916007);
    maps=unmaps=gets=puts_txwi=prepared=statuses=linear=generic=0;
    map_error=nonlinear_fail=cpu=synced=barrier=published=locked=false; gate_err=prepare_err=0;
}
static int send(void) { return mt76_dma_tx_queue_skb(&phy, &q, TXQ, &skb, NULL, NULL); }
static void rejected(int err, unsigned m, unsigned u, unsigned prep_count) {
    u16 old_head=q.head; int old_queued=q.queued; u32 old_ctrl=old_head<ARRAY_SIZE(desc)?desc[old_head].ctrl:0;
    assert(send()==err && maps==m && unmaps==u && prepared==prep_count && statuses==1);
    assert(!locked && !published && !barrier && !generic && puts_txwi==gets && q.head==old_head && q.queued==old_queued);
    if (old_head<ARRAY_SIZE(desc)) assert(desc[old_head].ctrl==old_ctrl);
    ++cases;
}
static void accepted(void) {
    int old=q.queued; u32 len=skb.len+(drv.drv_flags ? 2 : 0), vendor=min_t(u16,drv.txwi_size,NPU_TXWI_LEN);
    assert(send()==(int)slot && q.head==(slot+1)%(unsigned)q.ndesc && q.queued==old+1);
    assert(published && maps==1 && !unmaps && prepared==1 && !statuses && !puts_txwi && !locked);
    assert(desc[slot].ctrl==((len<<18)|(vendor<<1)|1) && desc[slot].addr==(u32)payload);
    assert(desc[slot].rsv==UINT64_C(0x5960318558916007) && !entries[slot].skb && !entries[slot].txwi);
    mt76_npu_txdesc_cleanup(&q,slot);
    assert(desc[slot].ctrl==((len<<18)|(vendor<<1)) && unmaps==0 && !puts_txwi); ++cases;
}
int main(void) {
    _Static_assert(sizeof(*desc)==208,"host adapter ABI");
    int sizes[]={512,1024};
    for(unsigned i=0;i<ARRAY_SIZE(sizes);i++) {
        int n=sizes[i];
        for(int free=1;free<=9;free++) for(int owner=0;owner<=1;owner++) {
            reset(n,n-1,n-free,true); desc[slot].ctrl=owner;
            if(owner || free<=5) { rejected(-ENOSPC,0,0,0); assert(!gets && !linear); } else accepted();
        }
    }
    reset(512,0,0,true); payload=0; accepted();
    reset(512,0,0,true); payload=U32_MAX-1499; accepted();
    reset(512,0,0,true); payload=U32_MAX-1498; rejected(-ERANGE,1,1,0);
    reset(512,0,0,true); payload=UINT64_C(0x100000000); rejected(-ERANGE,1,1,0);
    reset(512,0,0,true); skb.len=8191; drv.txwi_size=240; accepted();
    reset(512,0,0,true); skb.len=8192; rejected(-EMSGSIZE,0,0,0);
    reset(512,0,0,true); skb.len=8190; drv.drv_flags=1; rejected(-EMSGSIZE,0,0,0);
    reset(512,0,0,true); skb.headlen=99; skb.frags=&frag; accepted(); assert(linear==1 && !skb.frags);
    reset(512,0,0,true); nonlinear_fail=true; rejected(-ENOMEM,0,0,0); assert(!gets);
    reset(512,0,0,true); map_error=true; rejected(-ENOMEM,1,0,0);
    reset(512,0,0,true); prepare_err=-EPROTO; rejected(-EPROTO,1,1,1); assert(synced);
    reset(512,0,0,true); gate_err=-ESHUTDOWN; rejected(-ESHUTDOWN,0,0,0); assert(!gets);
    reset(512,0,0,true); phy.state=1; rejected(-ENOMEM,0,0,0); assert(!gets);
    reset(5,0,0,true); rejected(-ENOSPC,0,0,0);
    reset(512,512,0,true); rejected(-ENOSPC,0,0,0);
    reset(512,0,0,true); q.desc=NULL; rejected(-ENOSPC,0,0,0);
    reset(512,0,0,true); q.entry=NULL; rejected(-ENOSPC,0,0,0);
    reset(512,0,0,true); active=false; rejected(-ENODEV,0,0,0);
    reset(512,0,0,false); active=true; rejected(-ENODEV,0,0,0);
    reset(512,0,0,false); payload=UINT64_C(0x120000000); skb.len=9000; skb.headlen=8100;
    skb.frags=&frag; frag.len=900;
    assert(send()==77 && generic==1 && !linear && maps==2 && !barrier && !published); ++cases;
    printf("{\"cases\":%u}\n",cases);
    return 0;
}
