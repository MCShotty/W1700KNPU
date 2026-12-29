/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdint.h>
#include "airoha_tx8_cdm4.h"

/*
 * Only the ordinary FE-to-radio worker calls this wrapper. The host TX
 * copy worker does not carry a flow ID. Recovery walks are not traffic.
 * No packet, queue, flow entry or token is modified by the accounting path.
 */
#define LOCAL(offset) ((uintptr_t)(0x3e900000u + (offset)))

static inline void order(void)
{
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
}

static inline void add(volatile uint32_t *lo, volatile uint32_t *hi, uint32_t n)
{
    uint32_t old = *lo, next = old + n;

    *lo = next;
    if (next < old)
        ++*hi;
}

static inline __attribute__((always_inline)) void
charge(volatile struct tx8_dl_slot *slot, uint32_t owner, uint32_t length, uint32_t info)
{
    uint32_t seq = slot->seq;

    /* Single writer. Never let a reader combine credits from two leases. */
    slot->seq = seq | 1u;
    order();
    if (slot->stamp != owner) {
        slot->stamp = owner;
        slot->packets_lo = slot->packets_hi = 0;
        slot->bytes_lo = slot->bytes_hi = 0;
    }
    add(&slot->packets_lo, &slot->packets_hi, 1);
    add(&slot->bytes_lo, &slot->bytes_hi, length);
    slot->last_info = info;
    order();
    slot->seq = (seq | 1u) + 1;
}

uint32_t tx8_cdm4_handoff(volatile struct tx8_dl_slot *s, uint32_t owner, uint32_t length,
                          const volatile uint32_t *msg, const volatile uint8_t *band,
                          uint32_t info, uint32_t word0, uint32_t word2)
{
    volatile struct tx8_dl_header *ctrl = (void *)LOCAL(TX8_DL_CONTROL);
    uint32_t route = ((word0 >> 14) & 0xfff) | ((word2 >> 8) & 0x7f0000);

    ++ctrl->seen;
    order();
    if (s->owner != owner || ctrl->enabled != TX8_DL_ON ||
        msg[1] != info || msg[0] != word0 || msg[2] != word2 ||
        *band != ((word0 >> 25) & 1)) {
        ++ctrl->changed;
        return 0;
    }
    if (length < 14 || length > 4095 || route != s->route) {
        ++ctrl->invalid;
        return 0;
    }
    charge(s, owner, length, info);
    return 0;
}
