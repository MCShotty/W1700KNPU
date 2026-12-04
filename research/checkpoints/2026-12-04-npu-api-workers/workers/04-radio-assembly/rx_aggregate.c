#include "rx_aggregate.h"

#define ADDRESS_MASK 0x3fffffffu
#define CACHED_ALIAS 0x40000000u
#define DESC_ALIAS   0x80000000u

enum { DESCS_PER_BLOCK = 5, DESC_BYTES = 0x18 };

static uint32_t cached(uint32_t raw)
{
    return (raw & ADDRESS_MASK) | CACHED_ALIAS;
}

/* RV32 srai of the source halfword for a0; not the free routine's ABI. */
static uint32_t source_arg(uint16_t id)
{
    return (uint32_t)id | ((id & 0x8000u) ? 0xffff0000u : 0u);
}

static uint32_t source_word(const struct rxagg_config *cfg, uint16_t id)
{
    return cached(cfg->source_pool) + (source_arg(id) << 11);
}

static uint16_t recycle_token(const struct rxagg_config *cfg, uint32_t raw)
{
    return (uint16_t)((uint32_t)(raw - cfg->recycle_base) >> 7);
}

static void enqueue_one(const struct rxagg_ops *ops, uint16_t id,
                        uint32_t total, uint32_t flags, uint16_t length)
{
    if (ops->enqueue(ops->ctx, source_arg(id), total, 0u, 0u, 1u,
                     flags, length) != 0u)
        ops->return_source(ops->ctx, id);
}

static void singleton(const struct rxagg_state *state,
                      const struct rxagg_config *cfg,
                      const struct rxagg_ops *ops,
                      uint16_t id, uint16_t length, uint32_t metadata)
{
    const uint32_t mark = state->indication_word0 & 0xf0000000u;
    const int marked = mark == 0x10000000u || mark == 0x20000000u;

    if (marked)
        metadata |= mark;
    ops->write32(ops->ctx, source_word(cfg, id), metadata);
    if (!marked && cfg->singleton_gate == 0u &&
        (state->indication_word0 & 0xfffu) != 0x400u) {
        ops->divert_single(ops->ctx, id, metadata);
    } else {
        enqueue_one(ops, id, length, 2u, length);
    }
}

static void flush_packet(struct rxagg_state *state,
                         const struct rxagg_config *cfg,
                         const struct rxagg_ops *ops)
{
    const unsigned n = state->count;
    const uint32_t sum = state->total;
    const uint32_t first = source_word(cfg, state->pending[0].id);
    const uint32_t old = ops->read32(ops->ctx, first);
    unsigned j;

    ops->write32(ops->ctx, first, (old & 0xfffe0007u) | ((sum & 0x3fffu) << 3));
    for (j = 0; j < n; ++j) {
        const uint32_t ordinal = j + 1u;
        const uint32_t flags = (((uint32_t)n << 5) | (ordinal << 2) |
                                (ordinal == n ? 2u : 0u)) & 0xfeu;
        enqueue_one(ops, state->pending[j].id, sum & 0xffffu, flags,
                    state->pending[j].length);
    }
    state->count = 0u;
    state->total = 0u;
}

static void consume_descriptor(struct rxagg_state *state,
                               const struct rxagg_config *cfg,
                               const struct rxagg_ops *ops,
                               uint32_t word4, uint32_t word_c, uint16_t id)
{
    const uint32_t more = ((word4 >> 30) ^ 1u) & 1u;
    const uint16_t length = (uint16_t)((word4 >> 16) & 0x3fffu);
    uint32_t metadata = more | ((uint32_t)length << 3) | ((word_c >> 23) & 4u);

    if (((word4 >> 14) & 3u) == 1u)
        metadata |= 2u | (((word4 >> 4) & 0x7fu) << 17);

    if (state->discarding) {
        ops->return_source(ops->ctx, id);
        if (!more)
            state->discarding = 0u;
        return;
    }
    if (state->count == 0u) {
        if (!more) {
            singleton(state, cfg, ops, id, length, metadata);
            return;
        }
        ops->write32(ops->ctx, source_word(cfg, id), metadata);
    }

    state->pending[state->count].id = id;
    state->pending[state->count].length = length;
    ++state->count;
    state->total += length;
    if (!more) {
        flush_packet(state, cfg, ops);
    } else if (state->count == RXAGG_MAX_FRAGMENTS) {
        /* The stock fragment-limit drop, without the diagnostic print. */
        unsigned j;
        for (j = 0; j < state->count; ++j)
            ops->return_source(ops->ctx, state->pending[j].id);
        state->count = 0u;
        state->total = 0u;
        state->discarding = 1u;
    }
}

void rxagg_begin(struct rxagg_state *state, uint32_t indication_word0)
{
    state->indication_word0 = indication_word0;
    state->total = 0u;
    state->count = 0u;
    state->discarding = 0u;
}

int rxagg_consume_entry(struct rxagg_state *state,
                        const struct rxagg_config *cfg,
                        const struct rxagg_ops *ops,
                        uint32_t entry_word0, uint32_t entry_word1,
                        struct rxagg_block_return *tail)
{
    uint32_t raw = entry_word0;
    uint32_t left = (entry_word1 >> 4) & 0x7ffu;

    while (left != 0u) {
        const uint32_t block = cached(raw);
        const uint32_t used = left < DESCS_PER_BLOCK ? left : DESCS_PER_BLOCK;
        uint32_t slot;

        /* Preserve the ready-path access. Not-ready delay/handling is not
           in this interface; the caller supplies already-ready blocks. */
        (void)ops->read32(ops->ctx, block + 0x7cu);
        for (slot = 0; slot < used; ++slot) {
            const uint32_t d = ((block + DESC_BYTES * slot) & ADDRESS_MASK) | DESC_ALIAS;
            uint32_t word4, word_c;
            uint16_t id;

            if (slot == 0u)
                ops->discard_l1(ops->ctx, d);
            else if (slot == 2u)
                ops->discard_l1(ops->ctx, d + DESC_BYTES);
            word4 = ops->read32(ops->ctx, d + 4u);
            word_c = ops->read32(ops->ctx, d + 0xcu);
            id = ops->read16(ops->ctx, d + 0x10u);
            consume_descriptor(state, cfg, ops, word4, word_c, id);
        }
        left -= used;
        if (used == DESCS_PER_BLOCK) {
            ops->recycle_block(ops->ctx, raw, recycle_token(cfg, raw));
            /* Stock reads the link even if this was the last full block. */
            raw = ops->read32(ops->ctx, block + 0x78u);
        } else {
            tail->raw = raw;
            tail->token = recycle_token(cfg, raw);
            return 1;
        }
    }
    return 0;
}
