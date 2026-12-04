// SPDX-License-Identifier: GPL-2.0-only
/* Test-only objects. No probe, firmware state, or device MMIO is modified. */
#include "mt7996.h"
#include <net/page_pool/helpers.h>

#define AT(type, addr) ((type *)(unsigned long)(addr))

struct napi_struct *rx_fixture(const struct mt76_driver_ops *, u32, u32, u32);
struct sk_buff *rx_skb(struct sk_buff *, unsigned char *);
unsigned int rx_observe(struct sk_buff *, unsigned int);

struct napi_struct *rx_fixture(const struct mt76_driver_ops *ops, u32 lane,
			       u32 tail, u32 operational)
{
	static const struct mt76_bus_ops bus = { .type = MT76_BUS_MMIO };
	struct mt7996_dev *r = AT(struct mt7996_dev, 0x40000000);
	struct mt76_dev *m = &r->mt76;
	struct ieee80211_channel *ch = AT(struct ieee80211_channel, 0x40800000);
	struct net_device *net = AT(struct net_device, 0x40900000);
	struct airoha_npu *npu = AT(struct airoha_npu, 0x40a00000);
	enum mt76_rxq_id id = MT_RXQ_NPU0 + lane;
	struct mt76_queue *q = &m->q_rx[id];

	m->rev = 0x79900000;
	m->drv = ops;
	m->bus = &bus;
	m->dma_dev = AT(struct device, 0x40b00000);
	m->hw = m->phy.hw = AT(struct ieee80211_hw, 0x40700000);
	m->phy.dev = m;
	m->phy.priv = &r->phy;
	r->phy.mt76 = &m->phy;
	r->phy.dev = r;
	m->phys[0] = &m->phy;
	m->phy.state = operational ? BIT(MT76_STATE_RUNNING) : 0;
	m->phy.chandef.chan = ch;
	ch->center_freq = 2412;
	ch->band = NL80211_BAND_2GHZ;
	m->phy.sband_2g.sband.channels = ch;
	m->phy.sband_2g.sband.n_channels = 1;
	*(struct mt76_dev **)netdev_priv(net) = m;
	m->napi[id].dev = net;
	__skb_queue_head_init(&m->rx_skb[id]);
	m->mmio.npu = npu;
	npu->regmap = AT(struct regmap, 0x40c00000);
	m->mmio.npu_irq.requested = 3;
	m->mmio.npu_irq.running = true;
	m->npu_dma.hold = true;
	q->entry = AT(struct mt76_queue_entry, 0x40d00000);
	q->desc = AT(struct mt76_desc, 0x40e00000);
	q->ndesc = 512;
	q->head = (tail + 1) % 512;
	q->tail = tail;
	q->queued = 1;
	q->buf_size = 2120;
	q->flags = 0x208 | lane;
	q->dev = m;
	q->wed_regs = 0x30d180 + 16 * lane;
	q->page_pool = AT(struct page_pool, 0x40f00000);
	q->page_pool->p.dma_dir = DMA_FROM_DEVICE;
	q->entry[tail].buf = AT(void, 0x41000000);
	q->entry[tail].dma_addr[0] = 0x87200000;
	q->entry[tail].dma_len[0] = 1800;
	return &m->napi[id];
}

struct sk_buff *rx_skb(struct sk_buff *skb, unsigned char *page)
{
	skb->head = skb->data = page;
	skb->end = 1800;
	refcount_set(&skb->users, 1);
	atomic_set(&skb_shinfo(skb)->dataref, 1);
	return skb;
}

unsigned int rx_observe(struct sk_buff *skb, unsigned int field)
{
	struct ieee80211_rx_status *s = IEEE80211_SKB_RXCB(skb);

	switch (field) {
	case 0: return !!(s->flag & RX_FLAG_8023);
	case 1: return s->freq;
	case 2: return s->band;
	default: return skb->len;
	}
}
