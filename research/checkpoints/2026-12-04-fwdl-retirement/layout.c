#include "../2026-12-03-tx6p1-radio-response/layout_check.c"

FIELD(mt76_dev, queue_ops, 16104, 8);
FIELD(mt76_queue_ops, tx_cleanup, 48, 8);
FIELD(mt76_dev, q_mcu[MT_MCUQ_FWDL], 13408, 8);
static_assert(offsetof(struct mt76_dev, tx_wait) == 16736);
FIELD(mt76_queue, lock, 8, 4);
FIELD(mt76_queue, cleanup_lock, 12, 4);
