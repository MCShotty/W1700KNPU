#ifndef RX_AGGREGATE_H
#define RX_AGGREGATE_H

#include <stdint.h>

enum { RXAGG_MAX_FRAGMENTS = 7 };

struct rxagg_fragment {
    uint16_t id;
    uint16_t length;
};

/* One state per admitted indication, not per address entry or block. */
struct rxagg_state {
    uint32_t indication_word0;
    uint32_t total;
    unsigned count;
    unsigned discarding;
    struct rxagg_fragment pending[RXAGG_MAX_FRAGMENTS];
};

struct rxagg_config {
    uint32_t source_pool;    /* Value of native DAT_ram_3e90396c. */
    uint32_t recycle_base;   /* Value of native DAT_ram_3e902ce4. */
    uint8_t singleton_gate;  /* Snapshot of native DAT_ram_3e902a78. */
};

struct rxagg_block_return {
    uint32_t raw;
    uint16_t token;
};

struct rxagg_ops {
    void *ctx;
    /* Native-sized little-endian accesses at 32-bit CPU alias addresses. */
    uint32_t (*read32)(void *ctx, uint32_t address);
    uint16_t (*read16)(void *ctx, uint32_t address);
    void (*write32)(void *ctx, uint32_t address, uint32_t value);
    void (*discard_l1)(void *ctx, uint32_t address);

    /* After ctx, these are a0..a6. Zero takes ownership; nonzero does not. */
    uint32_t (*enqueue)(void *ctx, uint32_t id, uint32_t total,
                        uint32_t flow, uint32_t reason, uint32_t group,
                        uint32_t flags, uint32_t segment);
    /* Takes the caller-owned source, identified by its raw unsigned ID. */
    void (*return_source)(void *ctx, uint16_t id);
    /* Posts a hardware descriptor block, NOT an RX payload source. */
    void (*recycle_block)(void *ctx, uint32_t raw, uint16_t token);
    /* Only required for the native alternate singleton route. Publishes a
       type-4 item and takes ownership synchronously, with no busy result. */
    void (*divert_single)(void *ctx, uint16_t id, uint32_t metadata);
};

void rxagg_begin(struct rxagg_state *state, uint32_t indication_word0);

/* Consume one already accepted address-table pair, in indication order.
   Used blocks must be ready (status bit 31 clear) and readable, including
   the link after posting any full block. Pool/route config is stable for
   the call; callbacks are synchronous and must not reenter this state.

   Full blocks are posted by recycle_block in the call. Return 1 sets *tail
   to a partial block: the reader posts it after retiring the address entry
   and any per-four progress write. Return 0 leaves *tail untouched. This
   result is NOT enqueue status. The reader still retires empty entries.
   See README.md for the final residual progress ordering. */
int rxagg_consume_entry(struct rxagg_state *state,
                        const struct rxagg_config *cfg,
                        const struct rxagg_ops *ops,
                        uint32_t entry_word0, uint32_t entry_word1,
                        struct rxagg_block_return *tail);

#endif
