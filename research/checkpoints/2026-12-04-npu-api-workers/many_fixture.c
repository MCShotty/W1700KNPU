/* Typed queue inputs and read-only skb geometry for the multi-page receive probe. */
#include "mt7996.h"

extern struct napi_struct *rx_fixture(const struct mt76_driver_ops *, u32, u32, u32);
struct napi_struct *many_post(const struct mt76_driver_ops *, u32, u32, u32, u32);
void many_view(struct sk_buff *, u64 *);

struct napi_struct *many_post(const struct mt76_driver_ops *ops, u32 head, u32 n,
			      u32 queued, u32 up)
{
	struct mt76_dev *dev = (void *)0x40000000ul;
	struct napi_struct *napi = rx_fixture(ops, 0, head, up);
	struct mt76_queue *q = &dev->q_rx[MT_RXQ_NPU0];
	u32 j;

	q->queued = queued;
	q->head = (head + n) % 512;
	for (j = 0; j < n; j++) {
		struct mt76_queue_entry *e = &q->entry[(head + j) % 512];
		e->buf = (void *)(PAGE_OFFSET + 0x41000000ul + j * 0x9000 + ((j * 128) & 511));
		e->dma_addr[0] = 0x87200000 + j * 0x9000;
		e->dma_len[0] = 1800;
	}
	return napi;
}

void many_view(struct sk_buff *skb, u64 *o)
{
	struct skb_shared_info *s = skb_shinfo(skb);
	struct ieee80211_rx_status *rx = IEEE80211_SKB_RXCB(skb);
	u32 i;

	o[0] = skb->len;
	o[1] = skb_headlen(skb);
	o[2] = skb->data_len;
	o[3] = (unsigned long)skb->data;
	o[4] = s->nr_frags;
	o[5] = skb->truesize;
	o[6] = !!(rx->flag & RX_FLAG_8023);
	o[7] = rx->freq;
	o[8] = rx->band;
	for (i = 0; i < s->nr_frags; i++) {
		const skb_frag_t *f = &s->frags[i];
		o[9 + 4 * i] = (unsigned long)skb_frag_page(f);
		o[10 + 4 * i] = skb_frag_off(f);
		o[11 + 4 * i] = skb_frag_size(f);
		o[12 + 4 * i] = (unsigned long)skb_frag_address(f);
	}
}
