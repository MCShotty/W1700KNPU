#ifndef RV32_INDICATION_H
#define RV32_INDICATION_H

#include <stdint.h>

enum {
    RVIND_PRIMARY_SLOTS = 1536,
    RVIND_CREDIT_SLOTS = 8192,
    RVIND_BLOCK_RECORDS = 5,
    RVIND_RECORD_BYTES = 24
};

enum rvind_result { RVIND_CONSUMED = 0, RVIND_PHASE_MISS = 1 };
enum rvind_table { RVIND_SPECIAL = 0, RVIND_STATION = 1 };

/* RV32 CPU addresses of state/global slots, not the values in those slots.
 * *_ptr and credit_origin hold 32-bit values; station_roots is the start of
 * the inline pointer directory. A different layout may bind owned RAM. */
struct rvind_layout {
    uint32_t stats_ptr, primary_base_ptr, primary_index, primary_phase;
    uint32_t special_base_ptr, station_roots;
    uint32_t ticket_ack_ptr, primary_ack_ptr, primary_ack_count;
    uint32_t credit_index, credit_origin, credit_ring_ptr, credit_stats_ptr;
};
extern const struct rvind_layout rvind_8400c284_layout;

/* Synchronous width-specific operations. Loads return decoded little-endian
 * values. mmio_write32 observes a single write, not an interrupt or drain.
 * retry_delay receives the native loop count, not a time or a readiness test. */
struct rvind_bus {
    void *ctx;
    uint8_t  (*load8)(void *ctx, uint32_t addr);
    uint16_t (*load16)(void *ctx, uint32_t addr);
    uint32_t (*load32)(void *ctx, uint32_t addr);
    void (*store8)(void *ctx, uint32_t addr, uint8_t value);
    void (*store16)(void *ctx, uint32_t addr, uint16_t value);
    void (*store32)(void *ctx, uint32_t addr, uint32_t value);
    void (*retry_delay)(void *ctx, uint32_t iterations);
    void (*mmio_write32)(void *ctx, uint32_t addr, uint32_t value);
};

struct rvind_primary {
    /* phase is from the gate read; word1 is the subsequent header read. */
    uint32_t index, phase, word0, word1;
    uint32_t selector, first_ticket, ticket_count;
};

struct rvind_address {
    uint32_t ordinal, ticket, generation;
    uint32_t table_kind; /* enum rvind_table */
    uint32_t table_row, addr, word0, word1, record_count;
};

struct rvind_block {
    uint32_t raw_address, control_address, record_address;
    uint32_t first_record; /* ordinal within the address span, not the primary */
    uint32_t record_count; /* consecutive records in this block: 1..5 */
};

/* begin/end are optional scope notifications for a nonzero ticket count.
 * The consumer owns any per-primary scratch, including state across tickets.
 * consume_block is required and synchronous; returning means this chunk's
 * descriptor handling is over (including any native-equivalent drop), not
 * that any DMA, host publication, or interrupt has completed. No asynchronous
 * partial completion, front-end credits, link traversal or acks by the
 * consumer. Borrowed structs are valid only during the callback. */
struct rvind_consumer {
    void *ctx;
    void (*begin_primary)(void *ctx, const struct rvind_primary *primary);
    void (*consume_block)(void *ctx, const struct rvind_primary *primary,
                          const struct rvind_address *entry,
                          const struct rvind_block *block);
    void (*end_primary)(void *ctx, const struct rvind_primary *primary);
};

/* One non-reentrant step. The caller binds valid ops, naturally aligned mapped
 * addresses, and initialized state (index < 1536, phase < 8, credit index <
 * 8192). The stats object is required; the credit stats pointer may be zero.
 * No allocation, initialization, fault recovery or live synchronization. */
enum rvind_result rvind_step(const struct rvind_layout *layout,
                            const struct rvind_bus *bus,
                            const struct rvind_consumer *consumer);

#endif
