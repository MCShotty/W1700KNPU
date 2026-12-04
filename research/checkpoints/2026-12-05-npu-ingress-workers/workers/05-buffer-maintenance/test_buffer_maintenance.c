#if !defined(W19_HOSTED) || defined(NDEBUG)
#error "Build the test with W19_HOSTED and assertions enabled"
#endif

#include "buffer_maintenance.h"
#include "w19.h"
#include <assert.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Synthetic aperture only; numerical addresses never become host pointers. */
#define RAM_BASE   0x3e900000u
#define MODEL_GP   0x3e902000u
#define PUT_RING   0x3e904000u
#define INIT_TABLE 0x3e925000u
#define CONTEXT    0x3e92e000u
#define ACQ        0x840064b4u
#define REL        0x8400651cu

enum { RAM_BYTES = 0x40000, MAX_EVENTS = 0x4010 };
enum Kind { READ, WRITE, CALL };
typedef struct {
    enum Kind kind;
    uint32_t addr;
    unsigned n; /* bytes for memory; argument count for a call */
    uint32_t value; /* zero-extended memory value or call a0 */
} Event;

static uint8_t ram[RAM_BYTES], expected_ram[RAM_BYTES];
static Event plan[MAX_EVENTS];
static size_t plan_len, step;
static const char *case_name;

static size_t offset(uint32_t addr, unsigned width)
{
    assert(width == 2u || width == 4u);
    assert(addr >= RAM_BASE && addr <= RAM_BASE + RAM_BYTES - width);
    assert(addr % width == 0u);
    return (size_t)(addr - RAM_BASE);
}

static uint32_t load(const uint8_t *image, uint32_t addr, unsigned width)
{
    const size_t p = offset(addr, width);
    uint32_t word = 0u;
    for (unsigned b = 0; b < width; ++b)
        word |= (uint32_t)image[p + b] << (8u * b);
    return word;
}

static void store(uint8_t *image, uint32_t addr, unsigned width, uint32_t word)
{
    const size_t p = offset(addr, width);
    for (unsigned b = 0; b < width; ++b)
        image[p + b] = (uint8_t)(word >> (8u * b));
}

static void expect(enum Kind k, uint32_t addr, unsigned n, uint32_t value)
{
    assert(plan_len < MAX_EVENTS);
    plan[plan_len++] = (Event){k, addr, n, value};
    if (k == WRITE)
        store(expected_ram, addr, n, value);
}

static bool matches(size_t i, Event got)
{
    if (i >= plan_len)
        return false;
    const Event *want = &plan[i];
    return got.kind == want->kind && got.addr == want->addr &&
           got.n == want->n && got.value == want->value;
}

static void observe(Event got)
{
    if (!matches(step, got)) {
        fprintf(stderr, "%s: unexpected event %zu: kind=%d addr=%08" PRIx32
                        " n=%u value=%08" PRIx32 "\n",
                case_name, step, (int)got.kind, got.addr, got.n, got.value);
        abort();
    }
    ++step;
}

uint32_t bm_host_gp(void) { return MODEL_GP; }

uint32_t w19_read(uint32_t addr, unsigned width)
{
    const uint32_t value = load(ram, addr, width);
    observe((Event){READ, addr, width, value});
    return value;
}

void w19_write(uint32_t addr, unsigned width, uint32_t value)
{
    if (width == 2u)
        value = (uint16_t)value;
    observe((Event){WRITE, addr, width, value});
    store(ram, addr, width, value);
}

uint32_t w19_call(uint32_t addr, unsigned argc, uint32_t a0,
                  uint32_t a1, uint32_t a2, uint32_t a3)
{
    (void)a1;
    (void)a2;
    (void)a3;
    observe((Event){CALL, addr, argc, a0});
    /* Successful synthetic acquire / observed release return. No MMIO. */
    return 0u;
}

void w19_fence(void) { assert(0 && "unexpected fence in worker body"); }

static void fresh(const char *name)
{
    case_name = name;
    plan_len = step = 0;
    memset(ram, 0xa5, sizeof ram);
    store(ram, MODEL_GP + 0x7dcu, 4u, PUT_RING);
    store(ram, MODEL_GP + 0x7e0u, 4u, INIT_TABLE);
    /* Descriptor contents are synthetic; workers only pass the addresses. */
    store(ram, 0x3e901bc4u, 4u, 2u);
    store(ram, 0x3e901ba8u, 4u, 3u);
    store(ram, 0x3e901b9cu, 4u, 4u);
}

static void finish(uint32_t a0)
{
    assert(a0 == 0u);
    assert(step == plan_len);
    assert(memcmp(ram, expected_ram, sizeof ram) == 0);
}

typedef struct {
    const char *name;
    uint32_t limit, index, input, stale_id;
    uint32_t count_in, count_out;
    bool has_context;
    uint32_t stat_in, stat_out;
    uint32_t want_offset, want_id, want_index;
} AppendCase;

static void test_append(const AppendCase *c)
{
    fresh(c->name);
    const uint32_t context = c->has_context ? CONTEXT : 0u;
    store(ram, MODEL_GP - 0x7e8u, 4u, c->limit);
    store(ram, MODEL_GP + 0x7ecu, 2u, c->index);
    store(ram, 0x3e901bb0u, 4u, c->count_in);
    store(ram, 0x3e901f08u, 4u, context);
    store(ram, CONTEXT + 0x4cu, 4u, c->stat_in);
    store(ram, 0x3e901ba4u, 2u, 0x22u);
    store(ram, MODEL_GP + 0x7d8u, 2u, 0x33u);
    for (uint32_t i = 0u; i < c->limit; ++i)
        store(ram, PUT_RING + 2u * i, 2u, 0u);
    store(ram, PUT_RING + 2u * c->index, 2u, c->stale_id);
    memcpy(expected_ram, ram, sizeof ram);

    /* Trace order from s2; all numeric outcomes are literal fixture pairs. */
    expect(CALL, ACQ, 1u, 0x3e901bc4u);
    expect(READ, MODEL_GP + 0x7ecu, 2u, c->index);
    expect(READ, MODEL_GP - 0x7e8u, 4u, c->limit);
    expect(READ, MODEL_GP + 0x7dcu, 4u, PUT_RING);
    expect(READ, 0x3e901bb0u, 4u, c->count_in);
    expect(READ, 0x3e901f08u, 4u, context);
    expect(WRITE, PUT_RING + c->want_offset, 2u, c->want_id);
    expect(WRITE, 0x3e901bb0u, 4u, c->count_out);
    expect(WRITE, MODEL_GP + 0x7ecu, 2u, c->want_index);
    if (c->has_context) {
        expect(READ, CONTEXT + 0x4cu, 4u, c->stat_in);
        expect(WRITE, CONTEXT + 0x4cu, 4u, c->stat_out);
    }
    expect(CALL, REL, 1u, 0x3e901bc4u);
    finish(bm_4b96(c->input));
}

static void test_init_table(bool populated)
{
    fresh(populated ? "reset-populated-table" : "reset-zero-table");
    store(ram, MODEL_GP - 0x7e8u, 4u, 5u);
    store(ram, MODEL_GP + 0x7ecu, 2u, 2u);
    store(ram, 0x3e901bb0u, 4u, 1u);
    store(ram, 0x3e901f08u, 4u, CONTEXT);
    store(ram, CONTEXT + 0x4cu, 4u, 9u);
    for (uint32_t i = 0u; i < 5u; ++i)
        store(ram, PUT_RING + 2u * i, 2u, i + 1u);
    for (uint32_t i = 0u; i < 0x4000u; ++i)
        store(ram, INIT_TABLE + 2u * i, 2u, populated ? 0x3fffu - i : 0u);
    store(ram, 0x3e901ba4u, 2u, populated ? 0x106u : 0u);
    store(ram, MODEL_GP + 0x7d8u, 2u, populated ? 0x20bu : 0u);
    memcpy(expected_ram, ram, sizeof ram);

    expect(CALL, ACQ, 1u, 0x3e901ba8u);
    expect(CALL, ACQ, 1u, 0x3e901b9cu);
    expect(READ, MODEL_GP + 0x7e0u, 4u, INIT_TABLE);
    for (uint32_t off = 0u; off < 0x8000u; off += 2u)
        expect(WRITE, INIT_TABLE + off, 2u, off / 2u);
    expect(WRITE, 0x3e901ba4u, 2u, 0u);
    expect(WRITE, MODEL_GP + 0x7d8u, 2u, 0u);
    expect(CALL, REL, 1u, 0x3e901ba8u);
    expect(CALL, REL, 1u, 0x3e901b9cu);

    /* Reject hypothetical bad trace entries only; do not run bad lock flows. */
    const size_t first_release = plan_len - 2u;
    assert(!matches(0u, (Event){CALL, ACQ, 1u, 0x3e901b9cu}));
    assert(!matches(1u, (Event){READ, MODEL_GP + 0x7e0u, 4u, INIT_TABLE}));
    assert(!matches(first_release, (Event){CALL, REL, 1u, 0x3e901b9cu}));
    assert(!matches(first_release - 1u, (Event){CALL, REL, 1u, 0x3e901ba8u}));
    assert(!matches(first_release - 2u, (Event){WRITE, 0x3e901ba4u, 4u, 0u}));
    assert(!matches(first_release - 2u, (Event){WRITE, INIT_TABLE + 0x8000u, 2u, 0x4000u}));
    finish(bm_4e1c());
}

int main(void)
{
    static const AppendCase cases[] = {
        { .name = "empty-no-context", .limit = 5u, .input = 0xa5a50031u,
          .count_out = 1u, .want_id = 0x31u, .want_index = 1u },
        { .name = "populated-mid-ring", .limit = 5u, .index = 2u,
          .input = 0xface0242u, .stale_id = 0x11u, .count_in = 2u, .count_out = 3u,
          .has_context = true, .stat_in = 10u, .stat_out = 11u,
          .want_offset = 4u, .want_id = 0x242u, .want_index = 3u },
        { .name = "equal-limit-and-stat-rollover", .limit = 5u, .index = 4u,
          .input = 0xa00a003au, .stale_id = 0x17u, .count_in = 4u, .count_out = 5u,
          .has_context = true, .stat_in = UINT32_MAX, .stat_out = 0u,
          .want_offset = 8u, .want_id = 0x3au, .want_index = 0u },
        { .name = "one-slot-ring", .limit = 1u, .input = 0x43210300u,
          .count_out = 1u, .want_id = 0x300u, .want_index = 0u },
        { .name = "sixteen-bit-and-word-rollover", .limit = 0x10000u, .index = 0xffffu,
          .input = 0x24680107u, .stale_id = 0x42u, .count_in = UINT32_MAX, .count_out = 0u,
          .want_offset = 0x1fffeu, .want_id = 0x107u, .want_index = 0u },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i)
        test_append(&cases[i]);
    test_init_table(false);
    test_init_table(true);
    puts("buffer maintenance: 5 append and 2 initialization cases passed");
    return 0;
}
