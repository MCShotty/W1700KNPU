#ifndef W19_HOSTED
#error "Build the RX ID-pop tests with -DW19_HOSTED"
#endif

#include "routine.h"
#include "rx_id_pop_arch.h"
#include "w19.h"
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#define LEN(a) (sizeof (a) / sizeof (a)[0])

/* Literal bus addresses in the oracle, independent of routine.c. Neither
   fixture claims to supply the gp of a particular running firmware image. */
struct fixture {
    uint32_t gp, limit, boundary, total, table_ptr, table, stats;
    uint32_t hart, selector, request, readback, release, tag, status;
};

static const struct fixture bank19 = {
    .gp = 0x3e9013a8u, .limit = 0x3e900bc0u, .boundary = 0x3e901b94u,
    .total = 0x3e901b98u, .table_ptr = 0x3e901b84u, .table = 0x3e881000u,
    .stats = 0x3e903100u,
    .hart = 0x439af2a5u, .selector = 0xd0e8af33u,
    .request = 0x1ec031ccu, .readback = 0x1ec0304cu, .release = 0x1ec0324cu,
    .tag = 0xa500u, .status = 1u
};

static const struct fixture bank31 = {
    .gp = 0x3e9017a8u, .limit = 0x3e900fc0u, .boundary = 0x3e901f94u,
    .total = 0x3e901f98u, .table_ptr = 0x3e901f84u, .table = 0x3e8a0000u,
    .stats = 0x3e903600u,
    .hart = 0x7c71ab00u, .selector = 0x313159ffu,
    .request = 0x1ec031fcu, .readback = 0x1ec0307cu, .release = 0x1ec0327cu,
    .tag = 0u, .status = 0u
};

struct vector {
    const char *name;
    const struct fixture *f;
    uint32_t capacity, slot, a0;
    uint16_t before, marker, after, id;
    bool occupied, have_stats, rollover;
};

/* Explicit outcomes and slot addresses: do not compute the expected branch,
   successor, or sign extension with the implementation's formulas. */
static const struct vector cases[] = {
    { .name = "linear pop with stats (marker equals old cursor)", .f = &bank19,
      .capacity = 8192u, .slot = 0x3e881004u, .a0 = 0x0137u,
      .before = 2u, .marker = 2u, .after = 3u, .id = 0x0137u,
      .occupied = true, .have_stats = true },
    { .name = "linear empty without stats (s5:120–124 shape)", .f = &bank19,
      .capacity = 8192u, .slot = 0x3e881000u, .a0 = UINT32_MAX,
      .before = 0u, .marker = 1u, .after = 0u },
    { .name = "capacity wrap pop without stats, ID zero", .f = &bank31,
      .capacity = 8u, .slot = 0x3e8a000eu, .a0 = 0u,
      .before = 7u, .marker = 1u, .after = 0u, .id = 0u, .occupied = true },
    { .name = "capacity wrap empty with stats, miss counter wraps", .f = &bank19,
      .capacity = 8u, .slot = 0x3e88100eu, .a0 = UINT32_MAX,
      .before = 7u, .marker = 0u, .after = 7u,
      .have_stats = true, .rollover = true },
    { .name = "u16 rollover pop, ID 0x8000, both pop counters wrap", .f = &bank31,
      .capacity = 0x10000u, .slot = 0x3e8bfffeu, .a0 = 0xffff8000u,
      .before = 0xffffu, .marker = 1u, .after = 0u, .id = 0x8000u,
      .occupied = true, .have_stats = true, .rollover = true },
    { .name = "linear empty with high-bit boundary and stats", .f = &bank31,
      .capacity = 0x10000u, .slot = 0x3e8afffeu, .a0 = UINT32_MAX,
      .before = 0x7fffu, .marker = 0x8000u, .after = 0x7fffu,
      .have_stats = true },
    { .name = "ID 0xffff returns empty bits but still pops", .f = &bank31,
      .capacity = 0x10000u, .slot = 0x3e8a0002u, .a0 = UINT32_MAX,
      .before = 1u, .marker = 3u, .after = 2u, .id = 0xffffu,
      .occupied = true, .have_stats = true },
    { .name = "largest nonnegative ID, boundary below next", .f = &bank31,
      .capacity = 0x10000u, .slot = 0x3e8a0008u, .a0 = 0x7fffu,
      .before = 4u, .marker = 1u, .after = 5u, .id = 0x7fffu,
      .occupied = true }
};

/* A bounded little-endian word image. Addresses are keys, never pointers.
   The script is also the lock protocol check: no access is permitted out
   of sequence. Request/release words are test latches, not hardware locks. */
struct word { uint32_t address, value, final; };
struct event { char op; uint32_t address; unsigned width; uint32_t value; };
static struct word image[16];
static struct event script[16];
static size_t nword, nevent, step;
static const struct vector *active;

static _Noreturn void fail(const char *why)
{
    fprintf(stderr, "%s at event %zu: %s\n", active->name, step, why);
    exit(EXIT_FAILURE);
}

#define CHECK(c) do { if (!(c)) fail(#c); } while (0)

static void seed(uint32_t address, uint32_t value, uint32_t final)
{
    CHECK((address & 3u) == 0u && nword < LEN(image));
    for (size_t i = 0; i < nword; ++i)
        CHECK(image[i].address != address);
    image[nword++] = (struct word){ address, value, final };
}

static void frozen(uint32_t address, uint32_t value)
{
    seed(address, value, value);
}

static struct word *lookup(uint32_t address)
{
    for (size_t i = 0; i < nword; ++i)
        if (image[i].address == (address & ~3u))
            return &image[i];
    fprintf(stderr, "unmapped guest address 0x%08" PRIx32 "\n", address);
    fail("access outside fixture");
}

static void plan(char op, uint32_t address, unsigned width, uint32_t value)
{
    CHECK(nevent < LEN(script));
    script[nevent++] = (struct event){ op, address, width, value };
}

static void match(char op, uint32_t address, unsigned width, uint32_t value)
{
    CHECK(step < nevent);
    const struct event e = script[step];
    if (op != e.op || address != e.address || width != e.width || value != e.value) {
        fprintf(stderr, "expected %c 0x%08" PRIx32 "/%u = 0x%08" PRIx32
                        "; got %c 0x%08" PRIx32 "/%u = 0x%08" PRIx32 "\n",
                e.op, e.address, e.width, e.value, op, address, width, value);
        fail("trace mismatch");
    }
    ++step;
}

static uint32_t access_mask(uint32_t address, unsigned width)
{
    CHECK((width == 4u && (address & 3u) == 0u) ||
          (width == 2u && (address & 1u) == 0u));
    return width == 4u ? UINT32_MAX : 0xffffu;
}

uint32_t w19_rx_idpop_mhartid(void)
{
    const uint32_t hart = active->f->hart;
    match('C', 0xf14u, 0u, hart); /* CSR event, not a bus address. */
    return hart;
}

uint32_t w19_rx_idpop_gp(void)
{
    return active->f->gp;
}

uint32_t w19_read(uint32_t address, unsigned width)
{
    const uint32_t mask = access_mask(address, width);
    const unsigned shift = (address & 3u) * 8u;
    const uint32_t value = (lookup(address)->value >> shift) & mask;
    match('R', address, width, value);
    return value;
}

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    const uint32_t mask = access_mask(address, width);
    const unsigned shift = (address & 3u) * 8u;
    match('W', address, width, value);
    struct word *const w = lookup(address);
    w->value = (w->value & ~(mask << shift)) | ((value & mask) << shift);
}

uint32_t w19_call(uint32_t address, unsigned argc, uint32_t a0,
                  uint32_t a1, uint32_t a2, uint32_t a3)
{
    (void)address; (void)argc; (void)a0; (void)a1; (void)a2; (void)a3;
    fail("unexpected W19 callout");
}

void w19_fence(void)
{
    fail("unexpected architectural fence");
}

static void plan_count(uint32_t address, uint32_t before, uint32_t after)
{
    plan('R', address, 4u, before);
    plan('W', address, 4u, after);
}

static void run_case(const struct vector *v)
{
    const struct fixture *const f = v->f;
    const uint32_t stats = v->have_stats ? f->stats : 0u;
    const uint32_t pop_count = f->stats + 0x50u;
    const uint32_t miss_count = f->stats + 0x54u;
    const uint32_t total0 = v->rollover ? UINT32_MAX : 0x102030ffu;
    const uint32_t pop0 = v->rollover ? UINT32_MAX : 0x89abcdefu;
    const uint32_t miss0 = v->rollover ? UINT32_MAX : 0x607080ffu;
    const uint32_t total1 = v->occupied ? (v->rollover ? 0u : 0x10203100u) : total0;
    const uint32_t pop1 = v->occupied && v->have_stats
                          ? (v->rollover ? 0u : 0x89abcdf0u) : pop0;
    const uint32_t miss1 = !v->occupied && v->have_stats
                           ? (v->rollover ? 0u : 0x60708100u) : miss0;
    const uint32_t id_pair = (v->slot & 2u) != 0u
                             ? ((uint32_t)v->id << 16) | 6u : 0x00060000u | v->id;
    const uint32_t request = f->tag | 0x40u;

    active = v;
    nword = nevent = step = 0u;
    frozen(0x3e901bb8u, f->selector);
    seed(0x3e901bb4u, 0xc1350000u | v->before, 0xc1350000u | v->after);
    frozen(f->limit, v->capacity);
    frozen(f->boundary, 0x9b640000u | v->marker);
    frozen(0x3e901f08u, stats);
    frozen(f->table_ptr, f->table);
    frozen(v->slot & ~3u, id_pair);
    seed(f->total, total0, total1);
    seed(pop_count, pop0, pop1);
    seed(miss_count, miss0, miss1);
    seed(f->request, 0u, request);
    frozen(f->readback, f->status);
    seed(f->release, 0x3500u, f->tag);
    frozen(0x3e9040f0u, 0xac802291u); /* unrelated synthetic pending-TX cookie */

    plan('C', 0xf14u, 0u, f->hart);
    plan('R', 0x3e901bb8u, 4u, f->selector);
    plan('W', f->request, 4u, request);
    plan('R', f->readback, 4u, f->status);
    plan('R', 0x3e901bb4u, 2u, v->before);
    plan('R', f->limit, 4u, v->capacity);
    plan('R', f->boundary, 2u, v->marker);
    plan('R', 0x3e901f08u, 4u, stats);
    if (v->occupied) {
        plan_count(f->total, total0, total1);
        if (v->have_stats)
            plan_count(pop_count, pop0, pop1);
        plan('R', f->table_ptr, 4u, f->table);
        plan('R', v->slot, 2u, v->id);
        plan('W', 0x3e901bb4u, 2u, v->after);
    } else if (v->have_stats) {
        plan_count(miss_count, miss0, miss1);
    }
    plan('W', f->release, 4u, f->tag);

    const uint32_t result = w19_rx_id_pop_4c16();
    CHECK(step == nevent);
    CHECK(result == v->a0);
    for (size_t i = 0; i < nword; ++i)
        CHECK(image[i].value == image[i].final);
}

int main(void)
{
    for (size_t i = 0; i < LEN(cases); ++i)
        run_case(&cases[i]);
    printf("RX ID-pop: %zu scripted hosted cases passed\n", LEN(cases));
    return 0;
}
