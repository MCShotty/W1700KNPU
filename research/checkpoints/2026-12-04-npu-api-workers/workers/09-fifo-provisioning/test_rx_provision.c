#include "rx_provision.h"

#include <assert.h>
#include <string.h>

#define SRAM_BASE 0x3e8a0000u
#define CTX_BASE  0x3e900000u
#define TEST_STATS_BASE 0x3e8b0000u
#define HANDLE_SLOT 0x3e9030fcu
#define HANDLE_VALUE 0x12345678u
#define AUX_RESULT 0x84756612u
#define POISON 0xa5u
/* Synthetic band-0 addresses; band-1 values match s4's assertions. */
#define P0 0x3e8a1000u
#define S0 0x3e8a3000u
#define P1 0x3e8a7858u
#define S1 0x3e8a9670u
#define TABLE_BYTES 42u

struct write {
    uint32_t addr;
    unsigned width;
    uint32_t value;
};

static struct fixture {
    uint8_t sram[0xb000], ctx[0x5000], stats[0x1000];
    struct write log[3000];
    size_t stores;
    unsigned loads, aux_calls;
    uint32_t aux_selector;
} f;

static void put_le(uint8_t *p, unsigned width, uint32_t value)
{
    unsigned i;
    for (i = 0; i < width; ++i)
        p[i] = (uint8_t)(value >> (8u * i));
}

static void reset_fixture(void)
{
    memset(&f, 0, sizeof f);
    memset(f.sram, POISON, sizeof f.sram);
    memset(f.ctx, POISON, sizeof f.ctx);
    memset(f.stats, POISON, sizeof f.stats);
    put_le(f.ctx + (HANDLE_SLOT - CTX_BASE), 4, HANDLE_VALUE);
}

static uint8_t *region(uint8_t *p, uint32_t base, uint32_t size,
                       uint32_t addr, uint32_t n)
{
    uint32_t off;
    if (addr < base)
        return NULL;
    off = addr - base;
    return off < size && n <= size - off ? p + off : NULL;
}

static int test_permit(void *context, enum rx_access purpose,
                       uint32_t addr, uint32_t n)
{
    struct fixture *q = context;
    switch (purpose) {
    case RX_FIFO_STORAGE:
        return region(q->sram, SRAM_BASE, sizeof q->sram, addr, n) != NULL;
    case RX_STATS_STORAGE:
        return region(q->stats, TEST_STATS_BASE, sizeof q->stats, addr, n) != NULL;
    case RX_CONTEXT_READ:
        return addr == HANDLE_SLOT && n == 4u;
    case RX_CONTEXT_WRITE:
        return region(q->ctx, CTX_BASE, sizeof q->ctx, addr, n) != NULL;
    }
    return 0;
}

static void test_store(void *context, uint32_t addr, unsigned width,
                       uint32_t value)
{
    struct fixture *q = context;
    uint8_t *p;

    assert(width == 1u || width == 2u || width == 4u);
    assert((addr & (width - 1u)) == 0u);
    p = region(q->sram, SRAM_BASE, sizeof q->sram, addr, width);
    if (!p)
        p = region(q->ctx, CTX_BASE, sizeof q->ctx, addr, width);
    if (!p)
        p = region(q->stats, TEST_STATS_BASE, sizeof q->stats, addr, width);
    assert(p != NULL);
    assert(q->stores < sizeof q->log / sizeof q->log[0]);
    q->log[q->stores++] = (struct write){addr, width, value};
    put_le(p, width, value);
}

static uint32_t test_load32(void *context, uint32_t addr)
{
    struct fixture *q = context;
    const uint8_t *p;
    assert(addr == HANDLE_SLOT && q->stores == 6u);
    ++q->loads;
    p = q->ctx + (addr - CTX_BASE);
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t test_aux(void *context, uint32_t h, uint32_t a1, uint32_t a2)
{
    struct fixture *q = context;
    assert(h == HANDLE_VALUE && a1 == 1u);
    assert(q->loads == 1u && q->stores == 6u);
    ++q->aux_calls;
    q->aux_selector = a2;
    return AUX_RESULT;
}

static const struct rx_io io = {&f, test_permit, test_store, test_load32, test_aux};

static void row(uint8_t *p, uint32_t id, uint32_t addr)
{
    put_le(p, 2, id);
    put_le(p + 4, 4, addr);
}

static void make_table(uint8_t *t)
{
    /* Out of selector order, nonzero skipped halfwords, an unrelated key,
     * and a terminator with only its two bytes in the supplied slice. */
    memset(t, 0x5c, TABLE_BYTES);
    row(t,      0x105, S1);
    row(t + 8,  0x102, P0);
    row(t + 16, 0x104, S0);
    row(t + 24, 0x106, P0);
    row(t + 32, 0x103, P1);
    put_le(t + 40, 2, 0xffffu);
}

static void expect_store(size_t i, uint32_t addr, unsigned width, uint32_t v)
{
    assert(i < f.stores);
    assert(f.log[i].addr == addr && f.log[i].width == width && f.log[i].value == v);
}

static void expect_poison(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; ++i)
        assert(p[i] == POISON);
}

static void expect_context(const struct write *writes, size_t n)
{
    size_t i, j;
    for (i = 0; i < sizeof f.ctx; ++i) {
        uint32_t addr = CTX_BASE + (uint32_t)i;
        uint8_t want = POISON;
        if (addr >= HANDLE_SLOT && addr - HANDLE_SLOT < 4u)
            want = (uint8_t)(HANDLE_VALUE >> (8u * (addr - HANDLE_SLOT)));
        for (j = 0; j < n; ++j) {
            if (addr >= writes[j].addr && addr - writes[j].addr < writes[j].width)
                want = (uint8_t)(writes[j].value >> (8u * (addr - writes[j].addr)));
        }
        assert(f.ctx[i] == want);
    }
}

static void expect_no_commit(void)
{
    assert(f.stores == 0u && f.loads == 0u && f.aux_calls == 0u);
    expect_context(NULL, 0);
    expect_poison(f.sram, sizeof f.sram);
    expect_poison(f.stats, sizeof f.stats);
}

static const struct expected_bank {
    uint32_t primary, staged, aux_selector;
    struct write context[7];
} expected[2] = {
    {P0, S0, 1, {{0x3e901f4e, 2, 0}, {0x3e902cec, 2, 0}, {0x3e902aa8, 4, P0},
                  {0x3e901f4c, 2, 0}, {0x3e9021f2, 2, 0}, {0x3e9045a0, 4, S0},
                  {0x3e902ab0, 4, AUX_RESULT}}},
    {P1, S1, 2, {{0x3e90390a, 2, 0}, {0x3e902aac, 2, 0}, {0x3e901f48, 4, P1},
                  {0x3e902ac4, 2, 0}, {0x3e902a7a, 2, 0}, {0x3e904594, 4, S1},
                  {0x3e902ce0, 4, AUX_RESULT}}}
};

static void expect_static(const struct expected_bank *e)
{
    size_t i;
    uint32_t j;
    assert(f.loads == 1u && f.aux_calls == 1u && f.aux_selector == e->aux_selector);
    for (i = 0; i < 7u; ++i)
        expect_store(i, e->context[i].addr, e->context[i].width, e->context[i].value);
    for (j = 0; j < 512u; ++j) {
        uint32_t a = e->primary + 12u * j;
        expect_store(i++, a,       4, UINT32_MAX);
        expect_store(i++, a + 4u,  4, 0);
        expect_store(i++, a + 8u,  2, 0);
        expect_store(i++, a + 11u, 1, 0);
        expect_store(i++, a + 10u, 1, 0);
    }
    for (j = 0; j < 128u; ++j) {
        uint32_t a = e->staged + 12u * j;
        expect_store(i++, a,      4, UINT32_MAX);
        expect_store(i++, a + 4u, 4, 0);
        expect_store(i++, a + 8u, 1, 0);
    }
    assert(f.stores == i && i == 2951u);
    /* Includes the bytes just outside both extents, the unselected bank,
     * and staged padding in every record (including the last one). */
    for (i = 0; i < sizeof f.sram; ++i) {
        uint32_t a = SRAM_BASE + (uint32_t)i;
        uint8_t want = POISON;
        if (a >= e->primary && a - e->primary < 0x1800u)
            want = (a - e->primary) % 12u < 4u ? 0xffu : 0;
        if (a >= e->staged && a - e->staged < 0x600u) {
            uint32_t offset = (a - e->staged) % 12u;
            if (offset < 9u)
                want = offset < 4u ? 0xffu : 0;
        }
        assert(f.sram[i] == want);
    }
    expect_context(e->context, 7);
    expect_poison(f.stats, sizeof f.stats);
}

struct denial {
    unsigned calls;
    struct rx_stats_request request;
};

static enum rx_lease_result deny(void *owner, const struct rx_stats_request *req,
                                 struct rx_stats_lease *lease)
{
    struct denial *d = owner;
    (void)lease;
    d->request = *req;
    ++d->calls;
    return RX_LEASE_UNAVAILABLE;
}

static void expect_request(const struct denial *d, uint32_t type, uint32_t words,
                           uint32_t slot, uint32_t pc, enum rx_stats_binding binding)
{
    assert(d->calls == 1u);
    assert(d->request.type == type && d->request.native_table_arg == 1u);
    assert(d->request.words == words && d->request.pointer_slot == slot);
    assert(d->request.return_pc == pc && d->request.binding == binding);
}

static void test_static(const uint8_t *table, int32_t input, int32_t effective)
{
    int32_t tail = -1;
    struct rx_fifo_selection sel;
    reset_fixture();
    assert(rx_fifo_select(input, table, TABLE_BYTES, &sel) == RX_OK);
    assert(sel.effective_band == effective);
    assert(sel.primary == expected[effective].primary);
    assert(sel.staged == expected[effective].staged);
    expect_no_commit();
    assert(rx_fifo_init_static(input, table, TABLE_BYTES, &io, &tail) == RX_OK);
    assert(tail == effective);
    if (input == 2) {
        struct denial d = {0};
        /* At the real split boundary this is bank 1, not direct stats(2). */
        assert(rx_stats_init_checked(tail, &io, deny, &d) == RX_NO_STATS_LEASE);
        expect_request(&d, 9, 250, 0x3e901f18, 0x8400a39a, RX_BIND_CALLBACK);
    }
    expect_static(&expected[effective]);
}

static void test_cycle(enum rx_fifo_kind kind, uint32_t count)
{
    uint32_t i, index = 0;
    for (i = 0; i < count; ++i) {
        assert(index == i);
        assert(rx_fifo_next(kind, index, &index));
    }
    assert(index == 0); /* 511 -> 0 or 127 -> 0. */
    assert(!rx_fifo_next(kind, count, &index) && index == 0);
    assert(!rx_fifo_next(kind, UINT32_MAX, &index) && index == 0);
}

static void test_static_rejection(const uint8_t *table)
{
    uint8_t t[TABLE_BYTES];
    struct rx_fifo_selection sel;
    int32_t tail = -1;
    reset_fixture();
    assert(rx_fifo_init_static(3, table, TABLE_BYTES, &io, &tail) == RX_UNSUPPORTED_BAND);
    assert(rx_fifo_init_static(0, table, TABLE_BYTES - 1u, &io, &tail) == RX_TABLE);
    memcpy(t, table, sizeof t);
    put_le(t + 32, 2, 0x106); /* Missing 0x103, not an ordinal lookup. */
    assert(rx_fifo_init_static(1, t, sizeof t, &io, &tail) == RX_TABLE);
    memcpy(t, table, sizeof t);
    put_le(t + 36, 4, 0xbe8a7858u); /* Synthetic alternate address, not mapped. */
    assert(rx_fifo_select(1, t, sizeof t, &sel) == RX_OK);
    assert(sel.primary == 0xbe8a7858u);
    assert(rx_fifo_init_static(1, t, sizeof t, &io, &tail) == RX_RANGE);
    put_le(t + 36, 4, UINT32_MAX - 3u); /* Aligned base, wrapping extent. */
    assert(rx_fifo_init_static(1, t, sizeof t, &io, &tail) == RX_RANGE);
    assert(tail == -1);
    expect_no_commit();
}

static void test_stats_route(int32_t group, uint32_t type, uint32_t words,
                             uint32_t slot, uint32_t pc, enum rx_stats_binding binding)
{
    struct denial d = {0};
    reset_fixture();
    assert(rx_stats_init_checked(group, &io, deny, &d) == RX_NO_STATS_LEASE);
    expect_request(&d, type, words, slot, pc, binding);
    expect_no_commit();
}

static void test_missing_lease(const uint8_t *table)
{
    struct denial d = {0};
    reset_fixture();
    assert(rx_stats_init_checked(0, &io, NULL, NULL) == RX_NO_STATS_LEASE);
    assert(rx_fifo_init_checked(2, table, TABLE_BYTES, &io, NULL, NULL) ==
           RX_NO_STATS_LEASE);
    expect_no_commit();
    assert(rx_fifo_init_checked(2, table, TABLE_BYTES, &io, deny, &d) ==
           RX_NO_STATS_LEASE);
    expect_request(&d, 9, 250, 0x3e901f18, 0x8400a39a, RX_BIND_CALLBACK);
    expect_no_commit();
}

int main(void)
{
    uint8_t table[TABLE_BYTES];
    make_table(table);
    test_static(table, 0, 0);
    test_static(table, 1, 1);
    test_static(table, 2, 1);
    test_cycle(RX_PRIMARY, 512);
    test_cycle(RX_STAGED, 128);
    test_static_rejection(table);
    test_stats_route(0, 10, 250, 0x3e901f04, 0x8400a3ae, RX_BIND_CALLBACK);
    test_stats_route(1,  9, 250, 0x3e901f18, 0x8400a39a, RX_BIND_CALLBACK);
    test_stats_route(2, 11,  28, 0x3e901f08, 0x8400a376, RX_BIND_STARTUP);
    test_stats_route(-1, 11, 28, 0x3e901f08, 0x8400a376, RX_BIND_STARTUP);
    test_missing_lease(table);
    return 0;
}
