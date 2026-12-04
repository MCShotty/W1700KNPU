#include "reader.h"

#define SOURCE_POOL_CELL 0x3e90396cu
#define OVERSIZE_MESSAGE 0x8401c6e4u
enum { RECORD_LIMIT = 7 };

/* Addressing and enqueue use the sign-extended halfword. Release uses the
 * original unsigned halfword. Keep the address arithmetic in RV32 bits. */
static uint32_t source_arg(uint16_t id)
{
    return (uint32_t)id | ((id & 0x8000u) ? 0xffff0000u : 0u);
}

static uint32_t source_header(uint16_t id)
{
    return rxr_cached(rxr_u32(SOURCE_POOL_CELL)) + (source_arg(id) << 11);
}

static void enqueue_packet(const struct rxr_packet *p)
{
    const unsigned n = p->count;
    const uint32_t total = p->total;
    /* Stock reloads the pool here, rather than retaining the first address. */
    const uint32_t first = source_header(p->id[0]);
    const uint32_t old = rxr_u32(first);

    rxr_s32(first, (old & 0xfffe0007u) | ((total & 0x3fffu) << 3));
    for (unsigned i = 0; i < n; ++i) {
        const uint16_t id = p->id[i];
        const unsigned ordinal = i + 1u;
        const uint32_t flags = ((n << 5) | (ordinal << 2) |
                                (ordinal == n ? 2u : 0u)) & 0xfeu;
        if (rxr_enqueue(source_arg(id), total & 0xffffu, 0u, 0u, 1u,
                        flags, p->length[i]) != 0u)
            rxr_release(id);
    }
}

/* The reader supplies one zero-initialized packet state for the entire call,
 * retaining it across tickets. A terminal record ends either assembly or drop. */
void rxr_record(struct rxr_packet *p, uint32_t indication, uint32_t word4,
                uint32_t word_c, uint16_t id)
{
    /* One volatile pool load per descriptor, including drops and singletons. */
    const uint32_t header = source_header(id);
    const uint32_t more = ((word4 >> 30) ^ 1u) & 1u;
    const uint16_t length = (uint16_t)((word4 >> 16) & 0x3fffu);
    uint32_t metadata = ((uint32_t)length << 3) | more | ((word_c >> 23) & 4u);

    if (((word4 >> 14) & 3u) == 1u)
        metadata |= 2u | (((word4 >> 4) & 0x7fu) << 17);

    if (p->discarding) {
        rxr_release(id);
        if (more == 0u)
            p->discarding = 0u;
        return;
    }
    if (p->count == 0u) {
        if (more == 0u) {
            rxr_singleton(indication, id, metadata, header);
            return;
        }
        rxr_s32(header, metadata);
        p->total = 0u;
    }

    p->id[p->count] = id;
    p->length[p->count] = length;
    p->total += length;
    ++p->count;

    if (more == 0u) {
        enqueue_packet(p);
    } else if (p->count == RECORD_LIMIT) {
        /* The helper receives the native literal's address, not its text. */
        rxr_diagnostic((const char *)(uintptr_t)OVERSIZE_MESSAGE);
        for (unsigned i = 0; i < RECORD_LIMIT; ++i)
            rxr_release(p->id[i]);
        p->discarding = 1u;
    } else {
        return;
    }
    p->count = 0u;
    p->total = 0u;
}
