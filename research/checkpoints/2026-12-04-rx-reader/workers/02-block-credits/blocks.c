#include "reader.h"

enum {
    WAIT_STATS_PTR   = 0x3e901f04u,
    CREDIT_STATS_PTR = 0x3e901f08u,
    CREDIT_INDEX     = 0x3e901f40u,
    CREDIT_ORIGIN    = 0x3e902ce4u,
    CREDIT_RING_PTR  = 0x3e904634u,
    CREDIT_SLOTS     = 8192,
    BLOCK_RECORDS    = 5,
    RECORD_BYTES     = 0x18
};

void rxr_return_block(uint32_t raw)
{
    const uint16_t index = rxr_u16(CREDIT_INDEX);
    const uint32_t origin = rxr_u32(CREDIT_ORIGIN);
    const uint32_t ring = rxr_u32(CREDIT_RING_PTR);
    const uint32_t stats = rxr_u32(CREDIT_STATS_PTR);
    uint16_t next = (uint16_t)(index + 1u);

    if (next == CREDIT_SLOTS)
        next = 0;
    rxr_s16(ring + 2u * index, (uint16_t)((raw - origin) >> 7));
    rxr_s16(CREDIT_INDEX, next);
    if (stats != 0u)
        rxr_inc(stats + 0x40u);
}

static void delay_block(uint32_t control)
{
    const uint32_t status = rxr_u32(control + 0x7cu);
    volatile uint32_t step = 0, ticks = 0;

    /* c812 samples once; c824 tests that same word on every pass.
     * Nonnegative exits on pass one. Negative takes all ten delays,
     * including the last, then counts once and proceeds (not a retry read). */
    if ((status & 0x80000000u) == 0u)
        return;
    for (unsigned pass = 0; pass < 10u; ++pass) {
        for (step = 0; step < 100u; ++step)
            ++ticks;
    }
    rxr_inc(rxr_u32(WAIT_STATS_PTR) + 0x150u);
}

unsigned rxr_span(struct rxr_packet *packet, uint32_t indication,
                  uint32_t raw, uint32_t count, uint32_t *tail)
{
    while (count != 0u) {
        const uint32_t control = rxr_cached(raw);
        const uint32_t used = count < BLOCK_RECORDS ? count : BLOCK_RECORDS;

        delay_block(control);
        for (uint32_t slot = 0; slot < used; ++slot) {
            const uint32_t d = ((control + RECORD_BYTES * slot) & 0x3fffffffu)
                               | 0x80000000u;
            if (slot == 0u)
                rxr_discard(d);
            else if (slot == 2u)
                rxr_discard(d + RECORD_BYTES);

            const uint32_t word4 = rxr_u32(d + 4u);
            const uint32_t word_c = rxr_u32(d + 0xcu);
            const uint16_t id = rxr_u16(d + 0x10u);
            rxr_record(packet, indication, word4, word_c, id);
        }

        if (used != BLOCK_RECORDS) {
            /* The ticket owner returns this after invalidation/per-four ACK. */
            *tail = raw;
            return 1;
        }
        rxr_return_block(raw);
        raw = rxr_u32(control + 0x78u); /* Read even at an exact-full end. */
        count -= BLOCK_RECORDS;
    }
    return 0;
}
