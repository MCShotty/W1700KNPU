// SPDX-License-Identifier: GPL-2.0-only
/* Test-only guest module. Exercise the packaged mt76 allocator on a private
 * IDR, without registering a radio, mapping a packet or issuing any I/O.
 */
#include <linux/module.h>
#include <linux/of.h>
#include <linux/vmalloc.h>
#include "mt7996/mt7996.h"

#define START MT7996_HW_TOKEN_SIZE
#define COUNT MT7996_TOKEN_SIZE

/* First, last, stop occupancy, wake occupancy, allocations, releases. */
static unsigned int results[6];
module_param_array_named(results, results, uint, NULL, 0444);

struct token_test {
	struct mt76_dev dev;
	struct mt76_phy other[2];
	struct mt76_queue queues[3];
	struct mt76_txwi_cache entries[COUNT + 1];
};

static bool blocked(struct mt76_dev *dev, bool expected)
{
	for (int band = 0; band < 3; band++)
		if (!!dev->phys[band]->q_tx[0]->blocked != expected)
			return false;
	return true;
}

static int exercise(struct token_test *test, bool shared)
{
	struct mt76_dev *dev = &test->dev;
	struct mt76_txwi_cache *extra = &test->entries[COUNT];
	bool wake = false;

	spin_lock_init(&dev->token_lock);
	init_waitqueue_head(&dev->tx_wait);
	dev->token_start = START;
	dev->token_size = COUNT;
	dev->phys[0] = &dev->phy;
	dev->phys[1] = &test->other[0];
	dev->phys[2] = &test->other[1];
	for (int i = 0; i < 3; i++)
		dev->phys[i]->q_tx[0] = &test->queues[shared && i == 2 ? 1 : i];

	/* Drive the IDR through its entire range, including the reserve
	 * beyond the point where the scheduler normally stops submission. */
	for (int i = 0; i < COUNT; i++) {
		struct mt76_txwi_cache *entry = &test->entries[i];
		int token;

		entry->phy_idx = i % 3;
		entry->qid = i < 3 ? MT_TXQ_PSD : MT_TXQ_BE;
		token = mt76_token_consume(dev, &entry);
		if (token != START + i || dev->token_count != i + 1 ||
		    idr_find(&dev->token, token) != entry ||
		    idr_find(&dev->token, token + 1) ||
		    !blocked(dev, i + 1 >= COUNT - MT76_TOKEN_FREE_THR))
			return -EINVAL;
		if (!i)
			results[0] = token;
		results[1] = token;
		if (i + 1 == COUNT - MT76_TOKEN_FREE_THR)
			results[2] = dev->token_count;
		results[4]++;
	}
	for (int i = 0; i < 3; i++)
		if (atomic_read(&dev->phys[i]->mgmt_tx_pending) != 1)
			return -EINVAL;
	if (mt76_token_consume(dev, &extra) != -ENOSPC ||
	    dev->token_count != COUNT || idr_find(&dev->token, START - 1))
		return -EINVAL;

	/* Reuse the first hole. A second removal before reuse must do
	 * nothing and leave the neighboring token intact. */
	if (mt76_token_release(dev, START, &wake) != &test->entries[0] ||
	    mt76_token_release(dev, START, &wake) || wake ||
	    dev->token_count != COUNT - 1 ||
	    idr_find(&dev->token, START + 1) != &test->entries[1] ||
	    mt76_token_consume(dev, &extra) != START)
		return -EINVAL;
	results[4]++;
	results[5]++;

	/* The odd stride visits every slot of this power-of-two range.
	 * Check the caller's wake decision on each side of the threshold. */
	static_assert(COUNT && !(COUNT & (COUNT - 1)));
	for (int i = 0; i < COUNT; i++) {
		unsigned int offset = (i * 8191) & (COUNT - 1);
		struct mt76_txwi_cache *old = offset ? &test->entries[offset] : extra;

		wake = false;
		if (mt76_token_release(dev, START + offset, &wake) != old ||
		    dev->token_count != COUNT - i - 1 ||
		    wake != (i == MT76_TOKEN_FREE_THR))
			return -EINVAL;
		if (wake) {
			results[3] = dev->token_count;
			mt76_set_tx_blocked(dev, false);
		}
		if (!blocked(dev, i < MT76_TOKEN_FREE_THR))
			return -EINVAL;
		results[5]++;
	}
	for (int i = 0; i < 3; i++)
		if (atomic_read(&dev->phys[i]->mgmt_tx_pending))
			return -EINVAL;
	return idr_is_empty(&dev->token) ? 0 : -EINVAL;
}

static int __init virt_tokens_init(void)
{
	if (!of_machine_is_compatible("linux,dummy-virt"))
		return -ENODEV;

	for (int shared = 0; shared <= 1; shared++) {
		struct token_test *test = vzalloc(sizeof(*test));
		int ret;

		if (!test)
			return -ENOMEM;
		idr_init(&test->dev.token);
		ret = exercise(test, shared);
		idr_destroy(&test->dev.token);
		vfree(test);
		if (ret)
			return ret;
	}
	return 0;
}

module_init(virt_tokens_init);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("W1700K isolated mt76 TX token test");
