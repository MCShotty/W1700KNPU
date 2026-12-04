/* Standalone little-endian C11 model of the admitted e51e staging slice.
 * Compile as a TU, or define W1700K_STAGE_DECL_ONLY before including this
 * file for the API only. No firmware symbols need to be linked into it.
 *
 * Native bindings (s1 asm, s2/s3 fixtures):
 *   fifo       = pointer from 0x3e904594, 128 aligned 12-byte records
 *   consumer   = &0x3e902a7a, 16-bit staging read cursor, 0..127
 *   budget     = &0x3e9021f0, 16-bit gather/retry limit
 *   pool_base  = &0x3e90396c, 32-bit buffer bank base word
 *   stats      = pointer from 0x3e901f18, aligned, >= 0xc4 bytes
 * These are descriptions, not hard-coded memory accesses. The binding and
 * backing storage must remain valid for one call. Neither the staging
 * producer cursor nor either host producer cursor is owned by this module.
 *
 * Caller supplies already-admitted single-consumer access, valid pool IDs,
 * lengths and mappings, and producer-to-consumer visibility. An observed
 * owner bit seals that record and its source until retirement; unowned
 * records can be published while gathering. Volatile preserves staging
 * accesses; it is not an inter-hart or DMA fence. Do not run this against a
 * live unsynchronized worker or infer admission from these addresses.
 * Start/park logic, primary work, loop-idle timing and stop/join are outside
 * this slice. No gate, READY flag, DMA/IRQ or free-list machinery is driven
 * here except through the caller's admitted leaf callbacks.
 */
#ifndef W1700K_STAGE_API
#define W1700K_STAGE_API

#include <stddef.h>
#include <stdint.h>

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "The staging records are little-endian"
#endif

enum { W1700K_STAGE_SLOTS = 128 };

struct w1700k_stage_record {
    uint32_t source_id;
    union {
        struct { uint16_t total, segment; } half;
        uint32_t word;
    } length;
    uint8_t flags;                   /* owner[0], last[1], ordinal[4:2], count[7:5] */
    uint8_t untouched[3];
};

_Static_assert(sizeof(struct w1700k_stage_record) == 12, "staging stride");
_Static_assert(offsetof(struct w1700k_stage_record, source_id) == 0 &&
               offsetof(struct w1700k_stage_record, length.half.total) == 4 &&
               offsetof(struct w1700k_stage_record, length.half.segment) == 6 &&
               offsetof(struct w1700k_stage_record, flags) == 8 &&
               offsetof(struct w1700k_stage_record, untouched) == 9,
               "staging record offsets");

/* f8be ABI: a0..a7, then metadata at 0(sp) on RV32. Group/flow/reason are 0;
 * fragments is the full flags >> 2, not just the count. No ctx argument.
 * 0 means the copy has finished and host publication is complete. A nonzero
 * return must be a synchronous rejection: no publication for this attempt,
 * no source returned and no outstanding or retained source reader. A busy
 * callback can still pulse the RX0 cursor. A parked/nonreturning or async
 * publisher must not be translated to this reject result.
 */
typedef int32_t w1700k_stage_rx0_fn(uint32_t source, uint32_t total,
                                    uint32_t group, uint32_t flow, uint32_t reason,
                                    uint32_t fragments, uint32_t segment,
                                    uint32_t last, uint32_t metadata);

struct w1700k_stage {
    volatile struct w1700k_stage_record *fifo;
    volatile uint16_t *consumer;
    const volatile uint16_t *budget;
    const volatile uint32_t *pool_base;
    volatile uint32_t *stats;
    w1700k_stage_rx0_fn *submit_rx0;
    /* 4d0e input: zero-extended low 16 bits of source_id. Consume this
     * reference synchronously; do not edit the FIFO or its consumer cursor. */
    void (*release_id)(uint32_t id);
    /* One aligned word read at the supplied metadata alias, per attempt. */
    uint32_t (*read_metadata)(void *ctx, uint32_t address);
    /* Optional spin hook, in native iteration counts (not wall time).
     * May let the producer progress, but never edit a sealed record. */
    void (*delay)(void *ctx, uint32_t iterations);
    void *ctx;                       /* for metadata and delay only */
};

enum w1700k_stage_status {
    W1700K_STAGE_INVALID = -2,       /* missing binding or cursor out of range */
    W1700K_STAGE_GATHER_WRAP = -1,   /* unsupported 16-bit miss-count rollover */
    W1700K_STAGE_EMPTY = 0,
    W1700K_STAGE_VALID,              /* shape accepted; NOT a delivery result */
    W1700K_STAGE_BAD_LAST,
    W1700K_STAGE_NONLAST_LIMIT,
    W1700K_STAGE_GATHER_TIMEOUT
};

/* One gather, then retire its selected prefix; no attempt to gather a second
 * packet. Both accepted and discarded records are released exactly once,
 * before clearing id, lengths, and finally flags, leaving bytes 9..11 alone.
 * The shared cursor is committed once afterward (even for a zero-length
 * rejected prefix), not on the initially empty path. Gather-rollover stop
 * preserves all records and the cursor, with probe counters already accrued.
 * All callbacks must return for this to be a bounded call.
 */
enum w1700k_stage_status w1700k_stage_once(const struct w1700k_stage *s);

#endif /* W1700K_STAGE_API */

#ifndef W1700K_STAGE_DECL_ONLY

enum stage_stat {
    S_FIRST_REJECT = 0x88,
    S_HEAD_EMPTY = 0x98,
    S_PROBE = 0x9c,
    S_OWNED_PROBE = 0xa0,
    S_VALID = 0xa4,
    S_LAST = 0xa8,
    S_LAST_COUNT_ORDINAL = 0xac,
    S_LAST_COUNT_SEEN = 0xb0,
    S_NONLAST_LIMIT = 0xb4,
    S_GATHER_TIMEOUT = 0xb8,
    S_PUBLISHED = 0xbc,
    S_RETIRED = 0xc0
};

static void stage_bump(const struct w1700k_stage *s, enum stage_stat byte_offset)
{
    ++s->stats[(unsigned)byte_offset / 4u];
}

static uint16_t stage_next(uint16_t i)
{
    return i == W1700K_STAGE_SLOTS - 1u ? 0 : (uint16_t)(i + 1u);
}

static void stage_delay(const struct w1700k_stage *s, uint32_t ticks)
{
    if (s->delay != NULL) {
        s->delay(s->ctx, ticks);
    } else {
        volatile uint32_t left = ticks;
        while (left != 0u)
            --left;
    }
}

static int32_t stage_submit(const struct w1700k_stage *s,
                            const volatile struct w1700k_stage_record *r,
                            uint32_t id)
{
    const uint32_t base = *s->pool_base;
    const uint32_t offset = id << 11;       /* RV32 arithmetic, full id word */
    const uint32_t flags = r->flags;
    const uint32_t meta_addr = ((base & 0x3fffffffu) | 0x40000000u) + offset;
    const uint32_t meta = s->read_metadata(s->ctx, meta_addr);
    const uint32_t segment = r->length.half.segment;   /* lhu, not lh */
    const uint32_t total = r->length.half.total;
    const uint32_t source = (((base + offset) & 0x3fffffffu) | 0x80000000u) + 128u;

    return s->submit_rx0(source, total, 0, 0, 0, flags >> 2, segment,
                         (flags >> 1) & 1u, meta);
}

enum w1700k_stage_status w1700k_stage_once(const struct w1700k_stage *s)
{
    if (s == NULL || s->fifo == NULL || s->consumer == NULL || s->budget == NULL ||
        s->pool_base == NULL || s->stats == NULL || s->submit_rx0 == NULL ||
        s->release_id == NULL || s->read_metadata == NULL)
        return W1700K_STAGE_INVALID;

    uint16_t cursor = *s->consumer;
    if (cursor >= W1700K_STAGE_SLOTS)
        return W1700K_STAGE_INVALID;
    if (!(s->fifo[cursor].flags & 1u)) {
        stage_bump(s, S_HEAD_EMPTY);
        return W1700K_STAGE_EMPTY;
    }

    uint16_t scan = cursor;
    unsigned accepted = 0;
    uint32_t misses = 0;
    enum w1700k_stage_status status = W1700K_STAGE_GATHER_TIMEOUT;
    for (;;) {
        stage_bump(s, S_PROBE);
        const uint32_t flags = s->fifo[scan].flags;
        if (!(flags & 1u)) {
            /* Native misses are u16. A ceiling of 0xffff can prevent native
             * timeout indefinitely. Stop only at the would-wrap transition,
             * before its delay; do not invent a discard or timeout. */
            if (misses == UINT16_MAX)
                return W1700K_STAGE_GATHER_WRAP;
            ++misses;
            stage_delay(s, 10000);
            if (misses > *s->budget)
                break;
            continue;
        }

        stage_bump(s, S_OWNED_PROBE);
        const unsigned n = accepted + 1u;
        const unsigned count = flags >> 5;
        if (flags & 2u) {
            const unsigned ordinal = (flags >> 2) & 7u;
            stage_bump(s, S_LAST);
            accepted = n;                    /* malformed last is retired too */
            if (count != ordinal)
                stage_bump(s, S_LAST_COUNT_ORDINAL);
            if (count != n)
                stage_bump(s, S_LAST_COUNT_SEEN);
            if (count == n && ordinal == n) {
                stage_bump(s, S_VALID);
                status = W1700K_STAGE_VALID;
            } else {
                status = W1700K_STAGE_BAD_LAST;
            }
            break;
        }

        /* No ordinal or length check here. At the nonlast boundary the
         * offending owned entry has been counted as a probe, not accepted. */
        if (n >= count) {
            stage_bump(s, S_NONLAST_LIMIT);
            status = W1700K_STAGE_NONLAST_LIMIT;
            break;
        }
        accepted = n;
        scan = stage_next(scan);
        if (misses > *s->budget)             /* cumulative, budget is live */
            break;
    }
    if (status == W1700K_STAGE_GATHER_TIMEOUT)
        stage_bump(s, S_GATHER_TIMEOUT);

    for (; accepted != 0u; --accepted) {
        volatile struct w1700k_stage_record *r = &s->fifo[cursor];
        uint32_t id = r->source_id;
        if (status == W1700K_STAGE_VALID) {
            int32_t rc = stage_submit(s, r, id);
            if (rc != 0) {
                uint32_t left = *s->budget;    /* sample per first rejection */
                id = r->source_id;
                stage_bump(s, S_FIRST_REJECT);
                while (left != 0u) {
                    rc = stage_submit(s, r, id);
                    --left;
                    if (rc == 0)
                        break;
                    stage_delay(s, 8000);     /* even the final retry failure */
                    id = r->source_id;
                }
            }
            if (rc == 0) {
                id = r->source_id;
                stage_bump(s, S_PUBLISHED);
            }
            /* Exhaustion drops this entry; it does not defer retirement,
             * abort siblings or undo a published sibling. No extra drop stat. */
        }
        cursor = stage_next(cursor);
        s->release_id(id & 0xffffu);
        r->source_id = UINT32_MAX;
        r->length.word = 0;
        r->flags = 0;
        stage_bump(s, S_RETIRED);
    }
    *s->consumer = cursor;
    return status;
}
#endif /* W1700K_STAGE_DECL_ONLY */
