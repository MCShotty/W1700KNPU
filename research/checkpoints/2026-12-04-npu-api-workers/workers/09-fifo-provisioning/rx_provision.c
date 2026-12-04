#include "rx_provision.h"

#define NATIVE_HANDLE UINT32_C(0x3e9030fc)
#define GETTER_FAILURE UINT32_C(0x3e878000)

struct bank {
    uint16_t primary_id, staged_id;
    uint32_t primary_reset[2], staged_reset[2];
    uint32_t primary_slot, staged_slot, aux_slot, aux_selector;
};

/* s1: four sh resets, two selected bases, then opaque service result. */
static const struct bank banks[2] = {
    {0x102, 0x104, {0x3e901f4e, 0x3e902cec}, {0x3e901f4c, 0x3e9021f2},
     0x3e902aa8, 0x3e9045a0, 0x3e902ab0, 1},
    {0x103, 0x105, {0x3e90390a, 0x3e902aac}, {0x3e902ac4, 0x3e902a7a},
     0x3e901f48, 0x3e904594, 0x3e902ce0, 2}
};

static uint32_t word_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int word_span(uint32_t addr, uint32_t bytes)
{
    return addr != 0 && (addr & 3u) == 0 && bytes != 0 &&
           bytes - 1u <= UINT32_MAX - addr;
}

/* Positive-length spans, compared without computing a wrapped end. */
static int disjoint(uint32_t a, uint32_t an, uint32_t b, uint32_t bn)
{
    return a < b ? b - a >= an : a - b >= bn;
}

/* s3: +2 is not read by the native lookup. Keep the first matching row for
 * each ID, but also require a terminator in this bounded offline view. */
static enum rx_status lookup_pair(const struct bank *b, const uint8_t *p,
                                  size_t bytes, uint32_t *pr, uint32_t *st)
{
    unsigned found = 0;

    while (bytes >= 2u) {
        unsigned id = (unsigned)p[0] | ((unsigned)p[1] << 8);
        if (id == 0xffffu)
            return found == 3u ? RX_OK : RX_TABLE;
        if (bytes < 8u)
            return RX_TABLE;
        if (id == b->primary_id && !(found & 1u)) {
            *pr = word_le(p + 4);
            found |= 1u;
        } else if (id == b->staged_id && !(found & 2u)) {
            *st = word_le(p + 4);
            found |= 2u;
        }
        p += 8;
        bytes -= 8u;
    }
    return RX_TABLE;
}

enum rx_status rx_fifo_select(int32_t band, const uint8_t *table, size_t bytes,
                              struct rx_fifo_selection *out)
{
    uint32_t primary = 0, staged = 0;
    enum rx_status rc;

    if (!out || !table)
        return RX_ARGUMENT;
    if (band == 2)
        band = 1;
    if (band != 0 && band != 1)
        return RX_UNSUPPORTED_BAND;
    rc = lookup_pair(&banks[band], table, bytes, &primary, &staged);
    if (rc != RX_OK)
        return rc;
    if (!word_span(primary, RX_PRIMARY_BYTES) ||
        !word_span(staged, RX_STAGED_BYTES) ||
        !disjoint(primary, RX_PRIMARY_BYTES, staged, RX_STAGED_BYTES))
        return RX_RANGE;
    out->effective_band = band;
    out->primary = primary;
    out->staged = staged;
    return RX_OK;
}

int rx_fifo_next(enum rx_fifo_kind kind, uint32_t index, uint32_t *next)
{
    uint32_t count;

    switch (kind) {
    case RX_PRIMARY: count = RX_PRIMARY_COUNT; break;
    case RX_STAGED: count = RX_STAGED_COUNT; break;
    default: return 0;
    }
    if (!next || index >= count)
        return 0;
    *next = (index + 1u == count) ? 0u : index + 1u;
    return 1;
}

static int permit(const struct rx_io *io, enum rx_access purpose,
                  uint32_t addr, uint32_t n)
{
    return io->permit(io->context, purpose, addr, n) != 0;
}

static enum rx_status fifo_preflight(int32_t band, const uint8_t *table,
                                    size_t bytes, const struct rx_io *io,
                                    struct rx_fifo_selection *sel)
{
    const struct bank *b;
    enum rx_status rc;
    unsigned i;

    if (!io || !io->permit || !io->store || !io->load32 || !io->auxiliary)
        return RX_ARGUMENT;
    rc = rx_fifo_select(band, table, bytes, sel);
    if (rc != RX_OK)
        return rc;
    b = &banks[sel->effective_band];
    if (!permit(io, RX_FIFO_STORAGE, sel->primary, RX_PRIMARY_BYTES) ||
        !permit(io, RX_FIFO_STORAGE, sel->staged, RX_STAGED_BYTES) ||
        !permit(io, RX_CONTEXT_READ, NATIVE_HANDLE, 4) ||
        !permit(io, RX_CONTEXT_WRITE, b->primary_slot, 4) ||
        !permit(io, RX_CONTEXT_WRITE, b->staged_slot, 4) ||
        !permit(io, RX_CONTEXT_WRITE, b->aux_slot, 4))
        return RX_RANGE;
    for (i = 0; i < 2; ++i) {
        if (!permit(io, RX_CONTEXT_WRITE, b->primary_reset[i], 2) ||
            !permit(io, RX_CONTEXT_WRITE, b->staged_reset[i], 2))
            return RX_RANGE;
    }
    return RX_OK;
}

static void fifo_commit(const struct rx_io *io,
                        const struct rx_fifo_selection *sel)
{
    const struct bank *b = &banks[sel->effective_band];
    void *ctx = io->context;
    uint32_t a, h, result, i;

    io->store(ctx, b->primary_reset[0], 2, 0);
    io->store(ctx, b->primary_reset[1], 2, 0);
    io->store(ctx, b->primary_slot, 4, sel->primary);
    io->store(ctx, b->staged_reset[0], 2, 0);
    io->store(ctx, b->staged_reset[1], 2, 0);
    io->store(ctx, b->staged_slot, 4, sel->staged);
    h = io->load32(ctx, NATIVE_HANDLE);
    result = io->auxiliary(ctx, h, 1, b->aux_selector);
    io->store(ctx, b->aux_slot, 4, result);

    for (i = 0; i < RX_PRIMARY_COUNT; ++i) {
        a = sel->primary + RX_FIFO_STRIDE * i;
        io->store(ctx, a, 4, UINT32_MAX);
        io->store(ctx, a + 4u, 4, 0);
        io->store(ctx, a + 8u, 2, 0);
        io->store(ctx, a + 11u, 1, 0);
        io->store(ctx, a + 10u, 1, 0);
    }
    for (i = 0; i < RX_STAGED_COUNT; ++i) {
        a = sel->staged + RX_FIFO_STRIDE * i;
        io->store(ctx, a, 4, UINT32_MAX);
        io->store(ctx, a + 4u, 4, 0);
        io->store(ctx, a + 8u, 1, 0);
    }
}

enum rx_status rx_fifo_init_static(int32_t band, const uint8_t *table,
                                   size_t bytes, const struct rx_io *io,
                                   int32_t *stats_band)
{
    struct rx_fifo_selection sel;
    enum rx_status rc = fifo_preflight(band, table, bytes, io, &sel);

    if (rc != RX_OK)
        return rc;
    fifo_commit(io, &sel);
    if (stats_band)
        *stats_band = sel.effective_band;
    return RX_OK;
}

/* s2: native type, word count, and destination slot. s3: unhooked a1.
 * s6: real return PCs and the two different checked binding classes. */
static const struct rx_stats_request stats_routes[3] = {
    {10, 1, 0xfa, 0x3e901f04, 0x8400a3ae, RX_BIND_CALLBACK},
    { 9, 1, 0xfa, 0x3e901f18, 0x8400a39a, RX_BIND_CALLBACK},
    {11, 1, 0x1c, 0x3e901f08, 0x8400a376, RX_BIND_STARTUP}
};

const struct rx_stats_request *rx_stats_request_for(int32_t entry_band)
{
    return &stats_routes[entry_band == 0 ? 0 : entry_band == 1 ? 1 : 2];
}

static enum rx_status stats_preflight(const struct rx_stats_request *r,
                                     const struct rx_io *io,
                                     rx_checked_stats_fn checked, void *owner,
                                     struct rx_stats_lease *lease)
{
    uint32_t need = 4u * r->words;

    if (!checked)
        return RX_NO_STATS_LEASE;
    if (!io || !io->permit || !io->store)
        return RX_ARGUMENT;
    if (!permit(io, RX_CONTEXT_WRITE, r->pointer_slot, 4))
        return RX_RANGE;
    lease->address = 0;
    lease->bytes = 0;
    if (checked(owner, r, lease) != RX_LEASE_ACCEPTED)
        return RX_NO_STATS_LEASE;
    if (lease->address == GETTER_FAILURE || lease->bytes < need ||
        !word_span(lease->address, lease->bytes) ||
        !disjoint(lease->address, need, r->pointer_slot, 4) ||
        !permit(io, RX_STATS_STORAGE, lease->address, need))
        return RX_RANGE;
    return RX_OK;
}

static void stats_commit(const struct rx_stats_request *r,
                         const struct rx_stats_lease *lease,
                         const struct rx_io *io)
{
    uint32_t i;

    io->store(io->context, r->pointer_slot, 4, lease->address);
    for (i = 0; i < r->words; ++i)
        io->store(io->context, lease->address + 4u * i, 4, 0);
}

enum rx_status rx_stats_init_checked(int32_t entry_band, const struct rx_io *io,
                                     rx_checked_stats_fn checked, void *owner)
{
    const struct rx_stats_request *r = rx_stats_request_for(entry_band);
    struct rx_stats_lease lease;
    enum rx_status rc = stats_preflight(r, io, checked, owner, &lease);

    if (rc != RX_OK)
        return rc;
    stats_commit(r, &lease, io);
    return RX_OK;
}

enum rx_status rx_fifo_init_checked(int32_t band, const uint8_t *table,
                                    size_t bytes, const struct rx_io *io,
                                    rx_checked_stats_fn checked, void *owner)
{
    struct rx_fifo_selection sel;
    struct rx_stats_lease lease;
    const struct rx_stats_request *r;
    enum rx_status rc = fifo_preflight(band, table, bytes, io, &sel);

    if (rc != RX_OK)
        return rc;
    r = rx_stats_request_for(sel.effective_band);
    rc = stats_preflight(r, io, checked, owner, &lease);
    if (rc != RX_OK)
        return rc;
    if (!disjoint(lease.address, 4u * r->words, sel.primary, RX_PRIMARY_BYTES) ||
        !disjoint(lease.address, 4u * r->words, sel.staged, RX_STAGED_BYTES))
        return RX_RANGE;
    fifo_commit(io, &sel);
    stats_commit(r, &lease, io);
    return RX_OK;
}
