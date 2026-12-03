/* Compile only: check the guest ABI used by the offline radio model. */
#include "mt7996/mt7996.h"
#include "mt7996/mcu.h"
#include "dma.h"

#define FIELD(s, f, pos, bytes) \
	static_assert(offsetof(struct s, f) == (pos) && \
		      sizeof(((struct s *)0)->f) == (bytes), #s "." #f)

static_assert(sizeof(struct sk_buff) <= 256);
FIELD(sk_buff, next, 0, 8);
FIELD(sk_buff, prev, 8, 8);
FIELD(sk_buff, len, 112, 4);
FIELD(sk_buff, tail, 184, 4);
FIELD(sk_buff, end, 188, 4);
FIELD(sk_buff, head, 192, 8);
FIELD(sk_buff, data, 200, 8);
static_assert(sizeof(struct sk_buff_head) == 24);
FIELD(sk_buff_head, next, 0, 8);
FIELD(sk_buff_head, prev, 8, 8);
FIELD(sk_buff_head, qlen, 16, 4);

static_assert(sizeof(struct mt76_queue) == 128);
FIELD(mt76_queue, entry, 16, 8);
FIELD(mt76_queue, desc, 32, 8);
FIELD(mt76_queue, head, 42, 2);
FIELD(mt76_queue, tail, 44, 2);
FIELD(mt76_queue, ndesc, 48, 4);
FIELD(mt76_queue, queued, 52, 4);
FIELD(mt76_queue, buf_size, 56, 4);
FIELD(mt76_queue, buf_offset, 62, 1);
FIELD(mt76_queue, desc_dma, 104, 8);
static_assert(sizeof(struct mt76_queue_entry) == 40);
FIELD(mt76_queue_entry, buf, 0, 8);
FIELD(mt76_queue_entry, dma_addr[0], 16, 8);
FIELD(mt76_queue_entry, dma_len[0], 32, 2);
static_assert(sizeof(struct mt76_desc) == 16);
FIELD(mt76_desc, buf0, 0, 4);
FIELD(mt76_desc, ctrl, 4, 4);
FIELD(mt76_desc, buf1, 8, 4);
FIELD(mt76_desc, info, 12, 4);
FIELD(mt76_queue_regs, cpu_idx, 8, 4);
FIELD(mt76_queue_regs, dma_idx, 12, 4);

static_assert(sizeof(struct mt7996_mcu_rxd) == 44);
FIELD(mt7996_mcu_rxd, len, 32, 2);
FIELD(mt7996_mcu_rxd, eid, 36, 1);
FIELD(mt7996_mcu_rxd, seq, 37, 1);
FIELD(mt7996_mcu_rxd, ext_eid, 40, 1);
static_assert(sizeof(struct mt76_connac2_mcu_txd) == 64);
FIELD(mt76_connac2_mcu_txd, cid, 36, 1);
FIELD(mt76_connac2_mcu_txd, seq, 39, 1);
static_assert(sizeof(struct mt76_connac2_patch_hdr) == 96);
FIELD(mt76_connac2_patch_hdr, hw_sw_ver, 20, 4);
FIELD(mt76_connac2_patch_hdr, patch_ver, 24, 4);
FIELD(mt76_connac2_patch_hdr, desc.n_region, 44, 4);
static_assert(sizeof(struct mt76_connac2_patch_sec) == 64);
FIELD(mt76_connac2_patch_sec, type, 0, 4);
FIELD(mt76_connac2_patch_sec, offs, 4, 4);
FIELD(mt76_connac2_patch_sec, size, 8, 4);
FIELD(mt76_connac2_patch_sec, info.addr, 12, 4);
FIELD(mt76_connac2_patch_sec, info.len, 16, 4);
FIELD(mt76_connac2_patch_sec, info.sec_key_idx, 20, 4);
FIELD(mt76_connac2_patch_sec, info.align_len, 24, 4);
