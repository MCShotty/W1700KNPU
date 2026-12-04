#include "rv32_indication.h"

const struct rvind_layout rvind_8400c284_layout = {
    .stats_ptr         = 0x3e901f18u,
    .primary_base_ptr  = 0x3e902aa0u,
    .primary_index     = 0x3e901fd4u,
    .primary_phase     = 0x3e904590u,
    .special_base_ptr  = 0x3e90458cu,
    .station_roots     = 0x3e901fdcu,
    .ticket_ack_ptr    = 0x3e904610u,
    .primary_ack_ptr   = 0x3e902a9cu,
    .primary_ack_count = 0x3e903908u,
    .credit_index      = 0x3e901f40u,
    .credit_origin     = 0x3e902ce4u,
    .credit_ring_ptr   = 0x3e904634u,
    .credit_stats_ptr  = 0x3e901f08u,
};

static void bump32(const struct rvind_bus *bus, uint32_t addr)
{
    uint32_t value = bus->load32(bus->ctx, addr);
    bus->store32(bus->ctx, addr, value + 1u);
}

/* s1:489–517,658–688. Use the raw link word in the RV32 subtraction. */
static void retire_block(const struct rvind_layout *l,
                         const struct rvind_bus *bus, uint32_t raw)
{
    void *ctx = bus->ctx;
    uint16_t index = bus->load16(ctx, l->credit_index);
    uint32_t origin = bus->load32(ctx, l->credit_origin);
    uint32_t ring = bus->load32(ctx, l->credit_ring_ptr);
    uint32_t stats = bus->load32(ctx, l->credit_stats_ptr);
    uint16_t next = (uint16_t)(index + 1u);

    if (next == RVIND_CREDIT_SLOTS)
        next = 0;
    bus->store16(ctx, ring + 2u * index, (uint16_t)((raw - origin) >> 7));
    bus->store16(ctx, l->credit_index, next);
    if (stats != 0u)
        bump32(bus, stats + 0x40u);
}

/* Whole blocks are retired here. Return a short tail to the ticket epilogue
 * so it cannot pass generation invalidation or an in-loop ticket ack. */
static int visit_span(const struct rvind_layout *l, const struct rvind_bus *bus,
                      const struct rvind_consumer *consumer,
                      const struct rvind_primary *p,
                      const struct rvind_address *e, uint32_t *tail_raw)
{
    uint32_t raw = e->word0;
    uint32_t first = 0;

    while (first < e->record_count) {
        struct rvind_block b;
        b.raw_address = raw;
        b.control_address = (raw & 0x3fffffffu) | 0x40000000u;
        b.record_address = (raw & 0x3fffffffu) | 0x80000000u;
        b.first_record = first;
        b.record_count = e->record_count - first;
        if (b.record_count > RVIND_BLOCK_RECORDS)
            b.record_count = RVIND_BLOCK_RECORDS;

        consumer->consume_block(consumer->ctx, p, e, &b);
        if (b.record_count < RVIND_BLOCK_RECORDS) {
            *tail_raw = raw;
            return 1;
        }
        retire_block(l, bus, raw);
        /* The native full-block path loads this even at end of span. */
        raw = bus->load32(bus->ctx, b.control_address + 0x78u);
        first += RVIND_BLOCK_RECORDS;
    }
    return 0;
}

static void ack_ticket(const struct rvind_layout *l, const struct rvind_bus *bus,
                       uint32_t selector, uint32_t masked_ticket)
{
    uint32_t port = bus->load32(bus->ctx, l->ticket_ack_ptr);
    bus->mmio_write32(bus->ctx, port, (masked_ticket << 16) | selector);
}

enum rvind_result rvind_step(const struct rvind_layout *l,
                            const struct rvind_bus *bus,
                            const struct rvind_consumer *consumer)
{
    void *ctx = bus->ctx;
    struct rvind_primary p;
    uint32_t stats = bus->load32(ctx, l->stats_ptr);
    uint32_t attempts = bus->load32(ctx, stats + 0x144u);
    uint32_t primary_addr, phase, next, last_ticket = 0;
    uint8_t ack_count;

    p.index = bus->load32(ctx, l->primary_index);
    bus->store32(ctx, stats + 0x144u, attempts + 1u);
    primary_addr = bus->load32(ctx, l->primary_base_ptr) + 8u * p.index;
    phase = bus->load8(ctx, l->primary_phase);
    p.phase = bus->load32(ctx, primary_addr + 4u) >> 29;
    if (p.phase != phase)
        return RVIND_PHASE_MISS;

    bump32(bus, bus->load32(ctx, l->stats_ptr) + 0x148u);
    if (p.index == RVIND_PRIMARY_SLOTS - 1u)
        bus->store8(ctx, l->primary_phase, (uint8_t)((p.phase + 1u) & 7u));
    next = p.index + 1u;
    if (next >= RVIND_PRIMARY_SLOTS)
        next = 0;

    p.word0 = bus->load32(ctx, primary_addr);
    p.word1 = bus->load32(ctx, primary_addr + 4u);
    p.selector = p.word0 & 0xfffu;
    p.first_ticket = (p.word0 >> 16) & 0xfffu;
    p.ticket_count = p.word1 & 0x1fffu;
    if (p.ticket_count != 0 && consumer->begin_primary)
        consumer->begin_primary(consumer->ctx, &p);

    for (uint32_t n = 0; n < p.ticket_count; ++n) {
        struct rvind_address e;
        uint32_t root_slot = l->station_roots + 4u * (p.selector >> 3);
        uint32_t base = bus->load32(ctx, l->special_base_ptr);
        uint32_t tail_raw = 0;
        int short_tail = 0;

        e.ordinal = n;
        e.ticket = (p.first_ticket + n) & 0xfffu;
        last_ticket = e.ticket;
        e.generation = e.ticket >> 10;
        e.table_row = e.ticket & 0x3ffu;
        e.table_kind = RVIND_SPECIAL;
        if (p.selector != 0x400u) {
            e.table_kind = RVIND_STATION;
            e.table_row |= (p.selector & 7u) << 10;
            base = bus->load32(ctx, root_slot);
        }
        e.addr = base + 8u * e.table_row;
        e.word1 = bus->load32(ctx, e.addr + 4u);
        if ((e.word1 >> 24) == 0xffu) {
            bus->retry_delay(ctx, 100u);
            if (e.table_kind == RVIND_STATION)
                base = bus->load32(ctx, root_slot);
            e.addr = base + 8u * e.table_row;
            e.word1 = bus->load32(ctx, e.addr + 4u);
        }
        if ((e.word1 >> 24) == e.generation) {
            e.record_count = (e.word1 >> 4) & 0x7ffu;
            e.word0 = bus->load32(ctx, e.addr);
            short_tail = visit_span(l, bus, consumer, &p, &e, &tail_raw);
        } else {
            bump32(bus, bus->load32(ctx, l->stats_ptr) + 0x14cu);
        }

        bus->store8(ctx, e.addr + 7u, 0xffu);
        if (((n + 1u) & 3u) == 0u)
            ack_ticket(l, bus, p.selector, e.ticket);
        if (short_tail)
            retire_block(l, bus, tail_raw);
    }
    if ((p.ticket_count & 3u) != 0u)
        ack_ticket(l, bus, p.selector, last_ticket);
    if (p.ticket_count != 0 && consumer->end_primary)
        consumer->end_primary(consumer->ctx, &p);

    bus->store32(ctx, l->primary_index, next);
    ack_count = (uint8_t)(bus->load8(ctx, l->primary_ack_count) + 1u);
    bus->store8(ctx, l->primary_ack_count, ack_count);
    if ((ack_count & 0x80u) != 0u) {
        uint32_t port = bus->load32(ctx, l->primary_ack_ptr);
        uint32_t reported = next == 0 ? RVIND_PRIMARY_SLOTS - 1u : next - 1u;
        bus->mmio_write32(ctx, port + 8u, reported);
        bus->store8(ctx, l->primary_ack_count, 0);
    }
    return RVIND_CONSUMED;
}
