/* Test-only page metadata and queue objects; no packet data or RX result is constructed here. */
#include "mt7996.h"
#include <net/page_pool/helpers.h>

#define PTR(type, value) ((type *)(unsigned long)(value))
#define DEVICE PTR(struct mt76_dev, 0x40000000)
#define RX0 ((unsigned char *)(PAGE_OFFSET + 0x41000000ul))
#define RX1 ((unsigned char *)(PAGE_OFFSET + 0x41009000ul + 128ul))

extern struct napi_struct *rx_fixture(const struct mt76_driver_ops *, u32, u32, u32);
struct napi_struct *sg_fixture(const struct mt76_driver_ops *, u32, u32, u32);
struct sk_buff *sg_skb(struct sk_buff *, unsigned char *);
void sg_observe(struct sk_buff *, u64 *);

const u64 sg_layout[] = {
	PAGE_OFFSET, VMEMMAP_START, PAGE_SHIFT, sizeof(struct page),
	(unsigned long)RX0, (unsigned long)RX1,
	offsetof(struct sk_buff, data_len), offsetof(struct sk_buff, truesize),
	offsetof(struct skb_shared_info, frags), sizeof(struct sk_buff),
	SKB_TRUESIZE(2120), sizeof(skb_frag_t),
	offsetof(struct sk_buff, len), offsetof(struct sk_buff, tail),
	offsetof(struct sk_buff, end), offsetof(struct sk_buff, head),
	offsetof(struct sk_buff, data), sizeof(struct skb_shared_info),
};

struct napi_struct *sg_fixture(const struct mt76_driver_ops *ops, u32 head,
			       u32 queued, u32 operational)
{
	struct napi_struct *napi = rx_fixture(ops, 0, head, operational);
	struct mt76_queue *q = &DEVICE->q_rx[MT_RXQ_NPU0];
	u32 second = (head + 1) % 512;

	q->head = (head + 2) % 512;
	q->queued = queued;
	q->entry[head].buf = RX0;
	q->entry[second].buf = RX1;
	q->entry[second].dma_addr[0] = 0x87209000;
	q->entry[second].dma_len[0] = 1800;
	return napi;
}

struct sk_buff *sg_skb(struct sk_buff *skb, unsigned char *page)
{
	skb->head = skb->data = page;
	skb->end = 1800;
	skb->truesize = SKB_TRUESIZE(2120);
	refcount_set(&skb->users, 1);
	atomic_set(&skb_shinfo(skb)->dataref, 1);
	return skb;
}

void sg_observe(struct sk_buff *skb, u64 *out)
{
	struct skb_shared_info *info = skb_shinfo(skb);
	struct ieee80211_rx_status *status = IEEE80211_SKB_RXCB(skb);
	skb_frag_t *frag = &info->frags[0];

	out[0] = skb->len;
	out[1] = skb->data_len;
	out[2] = skb_headlen(skb);
	out[3] = skb->tail;
	out[4] = skb->end;
	out[5] = (unsigned long)skb->head;
	out[6] = (unsigned long)skb->data;
	out[7] = info->nr_frags;
	out[8] = (unsigned long)skb_frag_page(frag);
	out[9] = skb_frag_off(frag);
	out[10] = skb_frag_size(frag);
	out[11] = !!(status->flag & RX_FLAG_8023);
	out[12] = status->freq;
	out[13] = status->band;
	out[14] = skb->truesize;
	out[15] = (unsigned long)skb_frag_address(frag);
	out[16] = (unsigned long)virt_to_page(RX0);
	out[17] = (unsigned long)virt_to_page(RX1);
}
