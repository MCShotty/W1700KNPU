#include "reader.h"

enum {
    STATS_PTR        = 0x3e901f18u,
    PRIMARY_INDEX    = 0x3e901fd4u,
    PRIMARY_BASE_PTR = 0x3e902aa0u,
    PRIMARY_PHASE    = 0x3e904590u,
    SPECIAL_BASE_PTR = 0x3e90458cu,
    STATION_ROOTS    = 0x3e901fdcu,
    TICKET_ACK_PTR   = 0x3e904610u,
    PRIMARY_ACK_PTR  = 0x3e902a9cu,
    PRIMARY_CREDITS  = 0x3e903908u,
    PRIMARY_SLOTS    = 0x600u
};

static void retry_delay(void)
{
    uint32_t left = 100u;
    volatile uint32_t scratch;

    /* Keep the native countdown stores local; do not poll a cell here. */
    do {
        scratch = --left;
    } while (left != 0u);
    (void)&scratch;
}

/* Explicit private-state stores avoid a freestanding memset dependency. */
static void init_packet(volatile struct rxr_packet *p)
{
    p->total = 0u;
    p->count = 0u;
    p->discarding = 0u;
    for (unsigned i = 0; i < sizeof p->id / sizeof p->id[0]; ++i) {
        p->id[i] = 0u;
        p->length[i] = 0u;
    }
}

static void ack_ticket(uint32_t selector, uint32_t ticket)
{
    uint32_t port = rxr_u32(TICKET_ACK_PTR);
    rxr_s32(port, (ticket << 16) | selector);
}

uint32_t w1700k_rx_read(void)
{
    uint32_t stats = rxr_u32(STATS_PTR);
    uint32_t attempts = rxr_u32(stats + 0x144u);
    uint32_t index = rxr_u32(PRIMARY_INDEX);
    rxr_s32(stats + 0x144u, attempts + 1u);

    uint32_t primary = rxr_u32(PRIMARY_BASE_PTR) + 8u * index;
    uint32_t phase = rxr_u8(PRIMARY_PHASE);
    uint32_t seen_phase = rxr_u32(primary + 4u) >> 29;
    if (seen_phase != phase)
        return 1u;

    rxr_inc(rxr_u32(STATS_PTR) + 0x148u);
    if (index == PRIMARY_SLOTS - 1u)
        rxr_s8(PRIMARY_PHASE, (uint8_t)((seen_phase + 1u) & 7u));
    uint32_t next = index + 1u;
    if (next >= PRIMARY_SLOTS)
        next = 0u;

    /* The count comes from a fresh word-1 load, not the phase probe. */
    uint32_t indication = rxr_u32(primary);
    uint32_t tickets = rxr_u32(primary + 4u) & 0x1fffu;
    uint32_t selector = indication & 0xfffu;
    uint32_t first = (indication >> 16) & 0xfffu;
    int station = selector != 0x400u;
    uint32_t root = STATION_ROOTS + 4u * (selector >> 3);
    struct rxr_packet packet;

    if (tickets != 0u)
        init_packet(&packet);
    for (uint32_t n = 0; n < tickets; ++n) {
        uint32_t ticket = (first + n) & 0xfffu;
        uint32_t row = ticket & 0x3ffu;
        /* Native reads this even when the station root supersedes it. */
        uint32_t base = rxr_u32(SPECIAL_BASE_PTR);
        if (station) {
            base = rxr_u32(root);
            row |= (selector & 7u) << 10;
        }
        uint32_t addr = base + 8u * row;
        uint32_t word1 = rxr_u32(addr + 4u);
        if ((word1 >> 24) == 0xffu) {
            retry_delay();
            if (station) {
                base = rxr_u32(root);
                addr = base + 8u * row;
            }
            word1 = rxr_u32(addr + 4u);
        }

        unsigned short_tail = 0u;
        uint32_t tail = 0u;
        if ((word1 >> 24) == (ticket >> 10)) {
            uint32_t count = (word1 >> 4) & 0x7ffu;
            uint32_t raw = rxr_u32(addr); /* Also read for a zero count. */
            if (count != 0u)
                short_tail = rxr_span(&packet, indication, raw, count, &tail);
        } else {
            rxr_inc(rxr_u32(STATS_PTR) + 0x14cu);
        }

        rxr_s8(addr + 7u, 0xffu);
        if (((n + 1u) & 3u) == 0u)
            ack_ticket(selector, ticket);
        if (short_tail == 1u)
            rxr_return_block(tail);
    }
    if ((tickets & 3u) != 0u)
        ack_ticket(selector, (first + tickets - 1u) & 0xfffu);

    rxr_s32(PRIMARY_INDEX, next);
    uint8_t credits = (uint8_t)(rxr_u8(PRIMARY_CREDITS) + 1u);
    rxr_s8(PRIMARY_CREDITS, credits);
    /* Test the sign bit of the byte just stored, without reloading it. */
    if ((credits & 0x80u) != 0u) {
        uint32_t port = rxr_u32(PRIMARY_ACK_PTR);
        rxr_s32(port + 8u, next == 0u ? PRIMARY_SLOTS - 1u : next - 1u);
        rxr_s8(PRIMARY_CREDITS, 0u);
    }
    return 0u;
}
