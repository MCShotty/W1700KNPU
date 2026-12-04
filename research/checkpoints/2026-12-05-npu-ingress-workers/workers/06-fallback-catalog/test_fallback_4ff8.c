#ifndef W19_HOSTED
#error "Build this test with -DW19_HOSTED"
#endif
#include "fallback_4ff8.h"
#include "w19.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Golden addresses and scripts are independent of the routine's constants. */
#define STATE    0x3e901bccu
#define COUNT    0x3e901bd4u
#define TRIES    0x3e901bdcu
#define USED     0x3e901be0u
#define CACHE    0x3e901be4u
#define DIR      0x8401b1ecu
#define TAKE     0x840064b4u
#define DROP     0x8400651cu
#define LOG      0x840048f4u

static const uint32_t table[2] = {0x8401b224u, 0x8401cfc8u};
static uint8_t meta[824], want[824], directory[16], rows[2][101 * 8];
static size_t row_bytes[2];
static bool held;
static const char *scenario = "fixture";

typedef struct {
    char op;
    uint32_t address;
    unsigned n;
    uint32_t args[5];
} Event;

static Event script[256];
static size_t scheduled, seen;

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s (event %zu/%zu): %s\n", scenario, seen, scheduled, #x); \
    abort(); \
} } while (0)
#define EV(op, a, n, ...) ((Event){(op), (a), (n), {__VA_ARGS__}})

static void plan(Event expected)
{
    CHECK(scheduled < sizeof script / sizeof script[0]);
    script[scheduled++] = expected;
}

static void observe(Event got)
{
    CHECK(seen < scheduled);
    const Event *expected = &script[seen];
    CHECK(got.op == expected->op && got.address == expected->address &&
          got.n == expected->n);
    const unsigned args = got.op == 'C' ? got.n : (got.op == 'W' ? 1u : 0u);
    CHECK(args <= 5u);
    for (unsigned i = 0; i < args; ++i) CHECK(got.args[i] == expected->args[i]);
    ++seen;
}

static bool fits(uint32_t a, unsigned n, uint32_t base, size_t bytes)
{
    return a >= base && n <= bytes && a - base <= bytes - n;
}

static void store(uint8_t *p, unsigned n, uint32_t v)
{
    for (unsigned i = 0; i < n; ++i) p[i] = (uint8_t)(v >> (8u * i));
}

static uint32_t load(const uint8_t *p, unsigned n)
{
    uint32_t value = 0u;
    for (unsigned i = 0; i < n; ++i) value |= (uint32_t)p[i] << (8u * i);
    return value;
}

static void patch(uint8_t *image, uint32_t a, unsigned n, uint32_t v)
{
    CHECK(fits(a, n, STATE, sizeof meta));
    store(image + (a - STATE), n, v);
}

uint32_t w19_read(uint32_t a, unsigned n)
{
    CHECK(held);
    observe(EV('R', a, n, 0u));
    if (fits(a, n, STATE, sizeof meta)) return load(meta + (a - STATE), n);
    if (fits(a, n, DIR, sizeof directory)) return load(directory + (a - DIR), n);
    for (unsigned g = 0; g < 2; ++g) {
        if (fits(a, n, table[g], row_bytes[g])) return load(rows[g] + (a - table[g]), n);
    }
    CHECK(false);
    return 0u;
}

void w19_write(uint32_t a, unsigned n, uint32_t v)
{
    CHECK(held);
    observe(EV('W', a, n, v));
    patch(meta, a, n, v);
}

static uint32_t modeled_call(Event e)
{
    observe(e);
    if (e.address == TAKE) {
        CHECK(!held);
        held = true;
    } else if (e.address == DROP) {
        CHECK(held && memcmp(meta, want, sizeof meta) == 0);
        held = false;
    } else {
        CHECK(e.address == LOG);
    }
    return 0u;
}

uint32_t w19_call(uint32_t a, unsigned n, uint32_t a0, uint32_t a1,
                  uint32_t a2, uint32_t a3)
{
    CHECK(n <= 4u);
    return modeled_call(EV('C', a, n, a0, a1, a2, a3));
}

uint32_t w19_4ff8_call5(uint32_t a, uint32_t a0, uint32_t a1,
                       uint32_t a2, uint32_t a3, uint32_t a4)
{
    return modeled_call(EV('C', a, 5u, a0, a1, a2, a3, a4));
}

void w19_fence(void) { CHECK(false); }

static void define(unsigned g, unsigned i, uint16_t type, uint8_t tag, uint32_t size)
{
    CHECK(g < 2u && i < 101u);
    uint8_t *p = rows[g] + 8u * i;
    store(p, 2u, type);
    p[2] = tag;
    p[3] = 0u;
    store(p + 4, 4u, size);
}

static void terminate(unsigned g, unsigned i)
{
    define(g, i, 0xffffu, 0u, 0u);
    row_bytes[g] = 8u * (i + 1u);
}

static void header(uint32_t count, uint32_t tries, uint32_t used)
{
    patch(meta, COUNT, 4u, count);
    patch(meta, TRIES, 4u, tries);
    patch(meta, USED, 4u, used);
}

static void seed_slot(unsigned i, uint16_t type, uint32_t address)
{
    patch(meta, CACHE + 8u * i, 2u, type);
    patch(meta, CACHE + 8u * i + 4u, 4u, address);
}

static void reset(void)
{
    CHECK(!held);
    memset(meta, 0xa5, sizeof meta);
    patch(meta, STATE, 4u, 0u);
    header(0u, 0u, 0u);
    memset(directory, 0x6d, sizeof directory);
    store(directory + 4, 4u, table[0]);
    store(directory + 12, 4u, table[1]);
    memset(rows, 0, sizeof rows);
    terminate(0u, 0u);
    terminate(1u, 0u);
}

static void rd(uint32_t a, unsigned n) { plan(EV('R', a, n, 0u)); }

static void wr(uint32_t a, unsigned n, uint32_t v)
{
    plan(EV('W', a, n, v));
    patch(want, a, n, v);
}

static void begin(const char *name)
{
    scenario = name;
    scheduled = seen = 0;
    memcpy(want, meta, sizeof want);
    plan(EV('C', TAKE, 1u, STATE));
    rd(USED, 4u);
    rd(COUNT, 4u);
}

static void release(void) { plan(EV('C', DROP, 1u, STATE)); }

static void keys(unsigned n)
{
    for (unsigned i = 0; i < n; ++i) rd(CACHE + 8u * i, 2u);
}

static void miss_prefix(unsigned group, uint32_t new_tries)
{
    rd(TRIES, 4u);
    rd(DIR + 4u + 8u * group, 4u);
    rd(table[group], 2u);
    wr(TRIES, 4u, new_tries);
}

static void hit(unsigned i, uint32_t type, uint32_t address)
{
    rd(CACHE + 8u * i + 4u, 4u);
    plan(EV('C', LOG, 3u, 0x8401b2f8u, type, address));
    release();
}

static void commit(unsigned i, uint32_t type, uint32_t address, uint32_t end)
{
    wr(CACHE + 8u * i, 2u, type);
    wr(CACHE + 8u * i + 4u, 4u, address);
    wr(USED, 4u, end);
    wr(COUNT, 4u, i + 1u);
    release();
}

static void run(uint32_t type, uint32_t group, uint32_t expected)
{
    CHECK(!held && type <= 0xffu && group == (type <= 0x80u ? 1u : 0u));
    const uint32_t result = fallback_4ff8_model(type, group);
    CHECK(result == expected && seen == scheduled && !held);
    CHECK(memcmp(meta, want, sizeof meta) == 0);
}

static void sequence(void)
{
    reset();
    define(1u, 0u, 3u, 0u, 0x11u);
    define(1u, 1u, 4u, 0u, 7u);
    terminate(1u, 2u);
    define(0u, 0u, 0x81u, 1u, 3u);
    terminate(0u, 1u);

    begin("cold: no tag read at cursor zero");
    miss_prefix(1u, 1u); rd(table[1] + 4u, 4u);
    commit(0u, 3u, 0x3e800000u, 0x11u);
    run(3u, 1u, 0x3e800000u);

    begin("group zero: align 0x11 to 0x20");
    keys(1u); miss_prefix(0u, 2u);
    rd(table[0] + 4u, 4u); rd(table[0] + 2u, 1u);
    commit(1u, 0x81u, 0x3e800020u, 0x23u);
    run(0x81u, 0u, 0x3e800020u);

    begin("second definition: align 0x23 to 0x40");
    keys(2u); miss_prefix(1u, 3u);
    rd(table[1] + 8u, 2u); rd(table[1] + 12u, 4u); rd(table[1] + 10u, 1u);
    commit(2u, 4u, 0x3e800040u, 0x47u);
    run(4u, 1u, 0x3e800040u);

    begin("head cache hit: no scan beyond match, no writes");
    keys(1u); hit(0u, 3u, 0x3e800000u);
    run(3u, 1u, 0x3e800000u);

    begin("definition sentinel: null entry and cursor reset");
    keys(3u); miss_prefix(1u, 4u);
    rd(table[1] + 8u, 2u); rd(table[1] + 16u, 2u);
    commit(3u, 5u, 0u, 0u);
    run(5u, 1u, 0u);

    begin("cached null: hit diagnostic, no new attempt");
    keys(4u); hit(3u, 5u, 0u);
    run(5u, 1u, 0u);

    reset();
    begin("first definition is the sentinel");
    miss_prefix(0u, 1u); commit(0u, 0x81u, 0u, 0u);
    run(0x81u, 0u, 0u);
}

static void count_boundary(bool reach_quota)
{
    reset();
    for (unsigned i = 0; i < 100u; ++i) {
        define(1u, i, (uint16_t)(i + 1u), 0u,
               i == 99u && reach_quota ? 0x773a0u : 32u);
        if (i < 99u) seed_slot(i, (uint16_t)(i + 1u), 0x3e800000u + 32u * i);
    }
    terminate(1u, 100u);
    header(99u, 99u, 0xc60u);
    /* An unpublished slot's bytes must not be considered a hit. */
    seed_slot(99u, 100u, 0x3e800c80u);

    begin("count 99: stop cache scan before slot 99, match final definition");
    keys(99u); miss_prefix(1u, 100u);
    for (unsigned i = 1u; i < 100u; ++i) rd(table[1] + 8u * i, 2u);
    rd(table[1] + 796u, 4u); rd(table[1] + 794u, 1u);
    commit(99u, 100u, 0x3e800c60u, reach_quota ? 0x78000u : 0xc80u);
    run(100u, 1u, 0x3e800c60u);

    if (reach_quota) {
        begin("both thresholds: no scan, no allocation-state write");
        release();
        plan(EV('C', LOG, 4u, 0x8401b2acu, 100u, 0x78000u, 100u));
        run(100u, 1u, 0x3e878000u);
    } else {
        begin("count 100 below byte quota: last cache slot hit");
        keys(100u); hit(99u, 100u, 0x3e800c60u);
        run(100u, 1u, 0x3e800c60u);
    }
}

static void start_boundary(const char *name, uint32_t prior_end,
                           uint32_t tries, uint32_t next_tries, bool admitted)
{
    reset();
    define(1u, 0u, 1u, 0u, prior_end);
    define(1u, 1u, 2u, 1u, 0x10u);
    terminate(1u, 2u);
    seed_slot(0u, 1u, 0x3e800000u);
    header(1u, tries, prior_end);

    begin(name);
    keys(1u); miss_prefix(1u, next_tries);
    rd(table[1] + 8u, 2u); rd(table[1] + 12u, 4u); rd(table[1] + 10u, 1u);
    if (admitted) {
        commit(1u, 2u, 0x3e877ff0u, 0x78000u);
        run(2u, 1u, 0x3e877ff0u);
    } else {
        /* want differs only at TRIES; script requires a4 and log before drop. */
        plan(EV('C', LOG, 5u, 0x8401b32cu, 2u, prior_end, 1u, 0x3e878000u));
        release();
        run(2u, 1u, 0x3e878000u);
    }
}

int main(void)
{
    sequence();
    count_boundary(false);
    count_boundary(true);
    start_boundary("near-end allocation fits", 0x77fefu, 1u, 2u, true);
    start_boundary("round to refused start; attempts wrap", 0x77ff1u, UINT32_MAX, 0u, false);
    start_boundary("byte threshold alone: start refusal, not quota", 0x78000u, 1u, 2u, false);
    puts("4ff8 hosted trace and state checks passed");
    return 0;
}
