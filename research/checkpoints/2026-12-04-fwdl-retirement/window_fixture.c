/* Portable contract check for the patched selector, not a device simulation. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

struct mt76_queue {
	uint16_t head, tail;
	int ndesc, queued, lock;
};
enum { MT_MCUQ_FWDL = 2 };
struct mt76_dev { struct mt76_queue *q_mcu[3]; bool selected; };
static int sample, reads, locks;
static bool expect_lock;

static void spin_lock_bh(int *v) { if ((*v)++) abort(); locks++; }
static void spin_unlock_bh(int *v) { if (--(*v)) abort(); }
static bool is_mt7996(struct mt76_dev *d) { return d->selected; }
static int mt76_dma_read_dma_idx(struct mt76_queue *q, int fallback)
{
	if ((bool)q->lock != expect_lock) abort();
	reads++;
	return sample >= 0 && sample < q->ndesc ? sample : fallback;
}
#include "selected.inc"

static unsigned long cases;
static void check(struct mt76_dev *dev, struct mt76_queue *q, int obs, int want)
{
	sample = obs; reads = locks = 0;
	if (mt76_dma_tx_cleanup_last(dev, q) != want || reads != 1 ||
	    locks != (int)expect_lock || q->lock) abort();
	cases++;
}

int main(void)
{
	const int sizes[] = {3, 5, 7, 16, 31, 64, 128};
	struct mt76_queue q = {0};
	struct mt76_dev dev = {.q_mcu[MT_MCUQ_FWDL] = &q, .selected = true};
	expect_lock = true;
	for (unsigned s = 0; s < sizeof(sizes)/sizeof(*sizes); s++) {
		int n = q.ndesc = sizes[s];
		for (int t = 0; t < n; t++) {
			bool reachable[128] = {false};
			int h = t;
			q.tail = t;
			for (int pending = 0; pending <= n - 2; pending++) {
				reachable[h] = true; q.head = h; q.queued = pending;
				for (int v = 0; v < n; v++)
					check(&dev, &q, v, reachable[v] ? v : t);
				check(&dev, &q, -1, t);
				check(&dev, &q, n, t);
				q.queued++;
				check(&dev, &q, h, t);
				h = h + 1 == n ? 0 : h + 1;
			}
		}
	}
	expect_lock = false;
	dev.selected = false; check(&dev, &q, 2, 2);
	dev.selected = true; dev.q_mcu[MT_MCUQ_FWDL] = NULL;
	check(&dev, &q, 3, 3);
	printf("%lu\n", cases);
}
