#include "stage.h"

static void add_one32(uint32_t address)
{
    const uint32_t old = rxs_u32(address);
    rxs_w32(address, old + 1u);
}

static void bump_stat(uint32_t offset)
{
    const uint32_t base = rxs_u32(RXS_STATS);
    add_one32(base + offset);
}

void rxs_gather(struct rxs_batch *batch)
{
    struct rxs_batch out = {.head = rxs_u16(RXS_CURSOR)};
    uint16_t scan = out.head;
    uint16_t misses = 0;
    const uint32_t first = rxs_u32(RXS_FIFO) + 12u * scan + 8u;
    if (!(rxs_u8(first) & 1u)) {
        bump_stat(0x98u);
        goto done;
    }
    out.commit = 1; /* Even if the accepted prefix stays empty. */

    for (;;) {
        /* e5a0: both pointer loads precede the probe-counter RMW. */
        const uint32_t stats = rxs_u32(RXS_STATS);
        const uint32_t fifo = rxs_u32(RXS_FIFO);
        const uint32_t flags = fifo + 12u * scan + 8u;
        add_one32(stats + 0x9cu);

        if (!(rxs_u8(flags) & 1u)) {
            misses = (uint16_t)(misses + 1u); /* Cumulative, including wrap. */
            rxs_delay(10000u);
            if (misses > rxs_u16(RXS_BUDGET))
                break;
            continue;
        }

        bump_stat(0xa0u);
        const uint16_t seen = (uint16_t)(out.accepted + 1u);
        /* e55c..e564: separate byte reads, even on a nonlast. */
        const uint8_t last = rxs_u8(flags) & 2u;
        const uint8_t count = rxs_u8(flags) >> 5;
        const uint8_t ordinal = (rxs_u8(flags) >> 2) & 7u;
        if (last) {
            bump_stat(0xa8u);
            if (count == seen) {
                const uint32_t base = rxs_u32(RXS_STATS);
                out.valid = (ordinal == seen);
                add_one32(base + (out.valid ? 0xa4u : 0xacu));
            } else {
                if (count != ordinal)
                    bump_stat(0xacu);
                bump_stat(0xb0u);
            }
            out.accepted = seen; /* Include the last, even if invalid. */
            goto done;
        }
        if (seen >= count) {
            bump_stat(0xb4u);
            goto done; /* Exclude this nonlast. */
        }

        out.accepted = seen;
        scan = rxs_next(scan);
        if (misses > rxs_u16(RXS_BUDGET))
            break;
    }
    bump_stat(0xb8u);

done:
    *batch = out;
}
