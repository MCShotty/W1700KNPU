#include "reader.h"

#define RX_STATS_PTR    0x3e901f18u
#define ALT_STATS_PTR   0x3e901f04u
#define ALT_RING_PTR    0x3e901f3cu
#define SINGLETON_GATE  0x3e902a78u
#define ALT_CURSOR      0x3e9046e4u

static void publish_type4(uint16_t id, uint32_t metadata)
{
    const uint16_t cursor = rxr_u16(ALT_CURSOR);
    uint32_t slot;

    for (;;) {
        /* Pin the index, not the base. The consumer supplies the marker. */
        slot = rxr_u32(ALT_RING_PTR) + (uint32_t)cursor * 0x10u;
        if (rxr_u32(slot) == 0xfeu)
            break;
        rxr_inc(rxr_u32(ALT_STATS_PTR) + 0x110u);

        /* Keep the native 100-count delay without assuming cycle timing. */
        volatile uint32_t scratch;
        (void)&scratch;
        for (uint32_t left = 100u; left != 0u;)
            scratch = --left;
    }

    /* Selected TX7's c96c publication island surrounds the two payload words. */
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
    rxr_s32(slot + 4u, (uint32_t)id);
    rxr_s32(slot + 8u, metadata);
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
    rxr_s32(slot, 4u);

    uint16_t next = (uint16_t)(cursor + 1u);
    rxr_inc(rxr_u32(ALT_STATS_PTR) + 0x134u);
    if (next == 0x800u)
        next = 0u;
    rxr_s16(ALT_CURSOR, next);
}

void rxr_singleton(uint32_t indication, uint16_t id, uint32_t metadata,
                   uint32_t source_header)
{
    const uint32_t mark = indication & 0xf0000000u;
    const int marked = mark == 0x10000000u || mark == 0x20000000u;

    if (marked) {
        metadata = (metadata & 0x0fffffffu) | mark;
        rxr_inc(rxr_u32(RX_STATS_PTR) + 0x150u);
    }
    rxr_s32(source_header, metadata);

    /* The native marked paths also read this byte, but ignore its value. */
    const uint8_t gate = rxr_u8(SINGLETON_GATE);
    if (!marked && gate == 0u && (indication & 0xfffu) != 0x400u) {
        publish_type4(id, metadata);
        return;
    }

    const uint32_t length = (metadata >> 3) & 0x3fffu;
    const uint32_t enqueue_id = (uint32_t)id |
        ((id & 0x8000u) ? 0xffff0000u : 0u);
    if (rxr_enqueue(enqueue_id, length, 0u, 0u, 1u, 2u, length) != 0u) {
        rxr_release((uint32_t)id);
        const uint32_t stats = rxr_u32(RX_STATS_PTR);
        if (stats != 0u)
            rxr_inc(stats + 0x20u);
    }
}
