#include "routine.h"
#include "w19.h"

#include <assert.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#ifdef NDEBUG
#error "Build the hosted test with assertions enabled"
#endif

#define LOOKUP UINT32_C(0x84005200)
#define DIAG UINT32_C(0x840048f4)
#define DIAG_FMT UINT32_C(0x8401c688)
#define TABLE_MODE UINT32_C(0x8400a364)
#define DESC_GLOBAL UINT32_C(0x3e9030fc)
#define RING_GLOBAL UINT32_C(0x3e901f3c)
#define POISON_WORD UINT32_C(0xa5a5a5a5)

enum { GUARD = 8, RING_BYTES = 0x8000, SLOTS = 2048, POISON = 0xa5 };
static uint8_t desc_mem[2 * GUARD + 4], ring_ptr_mem[2 * GUARD + 4];
static uint8_t ring_mem[2 * GUARD + RING_BYTES];
static char diag_text[64];

struct window { uint32_t addr; size_t size; uint8_t *bytes; };
static struct window mem[] = {
    { DESC_GLOBAL - GUARD, sizeof desc_mem, desc_mem },
    { RING_GLOBAL - GUARD, sizeof ring_ptr_mem, ring_ptr_mem },
    { 0, sizeof ring_mem, ring_mem }
};

enum op { CALL, STORE };
struct event { enum op op; uint32_t addr; unsigned n; uint32_t x, y, result; };
static struct event script[3 + 1 + 2 + SLOTS];
static size_t used, count;

static void push(struct event e)
{
    assert(count < sizeof script / sizeof script[0]);
    script[count++] = e;
}

static void call_event(uint32_t addr, unsigned argc, uint32_t a0, uint32_t a1,
                       uint32_t ret)
{
    push((struct event){ CALL, addr, argc, a0, a1, ret });
}

static void store_event(uint32_t addr, uint32_t value)
{
    push((struct event){ STORE, addr, 4, value, 0, 0 });
}

static uint32_t consume(enum op op, uint32_t addr, unsigned n, uint32_t x, uint32_t y)
{
    assert(used < count);
    const struct event *e = &script[used++];
    assert(e->op == op && e->addr == addr && e->n == n && e->x == x);
    if (op == CALL && n == 2)
        assert(e->y == y);
    return e->result;
}

static void reset(uint32_t ring_base)
{
    mem[2].addr = ring_base - GUARD;
    for (size_t i = 0; i < sizeof mem / sizeof mem[0]; ++i)
        memset(mem[i].bytes, POISON, mem[i].size);
    used = count = 0;
    diag_text[0] = '\0';
}

static void check_word(const uint8_t *span, uint32_t value)
{
    for (size_t i = 0; i < 2 * GUARD + 4; ++i) {
        uint8_t want = POISON;
        if (i >= GUARD && i < GUARD + 4)
            want = (uint8_t)(value >> (8u * (i - GUARD)));
        assert(span[i] == want);
    }
}

static void check_ring(int cleared)
{
    for (size_t i = 0; i < sizeof ring_mem; ++i) {
        uint8_t want = POISON;
        if (cleared && i >= GUARD && i < GUARD + RING_BYTES) {
            const size_t lane = (i - GUARD) % 16u;
            if (lane < 4)
                want = lane == 0 ? 0xfe : 0;
        }
        assert(ring_mem[i] == want);
    }
}

void w19_write(uint32_t addr, unsigned width, uint32_t value)
{
    (void)consume(STORE, addr, width, value, 0);
    for (size_t j = 0; j < sizeof mem / sizeof mem[0]; ++j) {
        const struct window *w = &mem[j];
        if (addr < w->addr || width > w->size || addr - w->addr > w->size - width)
            continue;
        const size_t off = addr - w->addr;
        for (unsigned i = 0; i < width; ++i)
            w->bytes[off + i] = (uint8_t)(value >> (8u * i));
        return;
    }
    assert(0 && "write outside mock windows");
}

uint32_t w19_call(uint32_t target, unsigned argc, uint32_t a0, uint32_t a1,
                  uint32_t a2, uint32_t a3)
{
    (void)a2;
    (void)a3;
    assert(target == LOOKUP || target == DIAG);
    const uint32_t ret = consume(CALL, target, argc, a0, a1);
    if (target == DIAG) {
        assert(a0 == DIAG_FMT);
        check_word(desc_mem, a1);
        check_word(ring_ptr_mem, POISON_WORD);
        check_ring(0);
        /* Interpret only this known guest format token, not a host pointer. */
        const int n = snprintf(diag_text, sizeof diag_text,
                               "PCIE_TOTAL_DESC_BASE=%" PRIx32 "\n", a1);
        assert(n >= 0 && (size_t)n < sizeof diag_text);
    }
    return ret;
}

/* Test-only interposition at 0x8400a364(2); no dispatcher or mode code runs. */
static void mode_callback(uint32_t mode)
{
    (void)consume(CALL, TABLE_MODE, 1, mode, 0);
    assert(diag_text[0] != '\0');
    check_word(ring_ptr_mem, POISON_WORD);
    check_ring(0);
}

static void expect_pre(uint32_t base, uint32_t diag_ret)
{
    call_event(LOOKUP, 1, 1, 0, base);
    store_event(DESC_GLOBAL, base);
    call_event(DIAG, 2, DIAG_FMT, base, diag_ret);
}

static void expect_post(uint32_t base)
{
    call_event(LOOKUP, 1, 0x19, 0, base);
    store_event(RING_GLOBAL, base);
    for (uint32_t i = 0; i < SLOTS; ++i)
        store_event(base + 16u * i, UINT32_C(0x000000fe));
}

static void test_pre(void)
{
    const uint32_t desc = UINT32_C(0xf1234bc0);
    const uint32_t ret = UINT32_C(0x8abc4567);
    reset(UINT32_C(0x91504000));
    expect_pre(desc, ret);
    assert(w19_b928() == ret);
    assert(used == count && count == 3);
    assert(strcmp(diag_text, "PCIE_TOTAL_DESC_BASE=f1234bc0\n") == 0);
    check_word(desc_mem, desc);
    check_word(ring_ptr_mem, POISON_WORD);
    check_ring(0);
}

static void test_post(void)
{
    const uint32_t base = UINT32_C(0x91504000);
    reset(base);
    for (unsigned pass = 0; pass < 2; ++pass) {
        /* Leave memory intact: the second call must still issue each store. */
        used = count = 0;
        expect_post(base);
        assert(w19_baae() == UINT32_C(0x9150c000));
        assert(used == count && count == 2050);
        assert(diag_text[0] == '\0');
        check_word(desc_mem, POISON_WORD);
        check_word(ring_ptr_mem, base);
        check_ring(1);
    }
}

static void test_ordered(void)
{
    const uint32_t desc = UINT32_C(0x0123abc0);
    const uint32_t ring = UINT32_C(0x92620000);
    const uint32_t ret = UINT32_C(0x4567ab89);
    reset(ring);
    expect_pre(desc, ret);
    call_event(TABLE_MODE, 1, 2, 0, 0);
    expect_post(ring);

    assert(w19_b928() == ret);
    assert(used == 3);
    assert(strcmp(diag_text, "PCIE_TOTAL_DESC_BASE=123abc0\n") == 0);
    mode_callback(2);
    assert(used == 4);
    assert(w19_baae() == UINT32_C(0x92628000));
    assert(used == count && count == 2054);
    check_word(desc_mem, desc);
    check_word(ring_ptr_mem, ring);
    check_ring(1);
}

int main(void)
{
    test_pre();
    test_post();
    test_ordered();
    return 0;
}
