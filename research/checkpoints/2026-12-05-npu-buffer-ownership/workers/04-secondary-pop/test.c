#ifndef W19_HOSTED
#error "Build test.c with -DW19_HOSTED"
#endif

#include "routine.h"
#include "w19.h"

#include <stdio.h>
#include <stdlib.h>

enum event_kind { EV_READ, EV_WRITE, EV_CALL, EV_GP, EV_FENCE };

struct event {
    enum event_kind kind;
    uint32_t address;
    unsigned width_or_argc;
    uint32_t value; /* read/gp reply, write payload, or call a0 */
};

static const struct event *script;
static size_t length, pos;
static const char *case_name;

#define CHECK(expr) do {                                               \
    if (!(expr)) {                                                     \
        fprintf(stderr, "%s, event %zu: %s\n", case_name, pos, #expr);   \
        exit(EXIT_FAILURE);                                           \
    }                                                                  \
} while (0)

static uint32_t take(enum event_kind kind, uint32_t address, unsigned n,
                     uint32_t input)
{
    CHECK(pos < length);
    const struct event *e = &script[pos];
    CHECK(e->kind == kind);
    CHECK(e->address == address);
    CHECK(e->width_or_argc == n);
    if (kind == EV_WRITE || kind == EV_CALL)
        CHECK(e->value == input);
    ++pos;
    return e->value;
}

uint32_t w19_read(uint32_t address, unsigned width)
{
    return take(EV_READ, address, width, 0u);
}

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    (void)take(EV_WRITE, address, width, value);
}

uint32_t w19_call(uint32_t address, unsigned argc, uint32_t a0, uint32_t a1,
                  uint32_t a2, uint32_t a3)
{
    CHECK(a1 == 0u && a2 == 0u && a3 == 0u);
    (void)take(EV_CALL, address, argc, a0);
    return 0u; /* Scripted normal completion, not a modeled hardware grant. */
}

void w19_fence(void)
{
    (void)take(EV_FENCE, 0u, 0u, 0u); /* No script expects a fence. */
}

uint32_t gp(void)
{
    return take(EV_GP, 0u, 0u, 0u);
}

/* Expected addresses are independent of the implementation's definitions. */
#define INDEX  UINT32_C(0x3e901ba4)
#define GPA    UINT32_C(0x20001000)
#define GPB    UINT32_C(0x21002000)
#define TABLEA UINT32_C(0x30000000)
#define TABLEB UINT32_C(0x31000000)
#define STATS  UINT32_C(0x32000000)

#define R16(a, v) {EV_READ,  (a), 2u, (v)}
#define R32(a, v) {EV_READ,  (a), 4u, (v)}
#define W16(a, v) {EV_WRITE, (a), 2u, (v)}
#define W32(a, v) {EV_WRITE, (a), 4u, (v)}
#define CALL(a) {EV_CALL, UINT32_C(a), 1u, UINT32_C(0x3e901b9c)}
#define RELEASE CALL(0x8400651c)
#define PREFIX(index, base, tail, stats)                                 \
    CALL(0x840064b4), R16(INDEX, (index)), {EV_GP, 0u, 0u, (base)},       \
    R16((base) + 0x7d8u, (tail)), R32(UINT32_C(0x3e901f08), (stats))

static const struct event positive[] = {
    PREFIX(0x12u, GPA, 0x20u, STATS),
    R32(GPA + 0x7e8u, 41u), W32(GPA + 0x7e8u, 42u),
    R32(STATS + 0x1cu, 0x7fffffffu), W32(STATS + 0x1cu, 0x80000000u),
    R32(GPA + 0x7e0u, TABLEA), R16(TABLEA + 0x24u, 0x1234u),
    W16(INDEX, 0x13u), RELEASE
};

static const struct event negative_no_stats[] = {
    PREFIX(3u, GPB, 8u, 0u),
    R32(GPB + 0x7e8u, UINT32_MAX), W32(GPB + 0x7e8u, 0u),
    R32(GPB + 0x7e0u, TABLEB), R16(TABLEB + 6u, 0x8000u),
    W16(INDEX, 4u), RELEASE
};

static const struct event occupied_minus_one_wrap[] = {
    PREFIX(0x3fffu, GPA, 1u, STATS),
    R32(GPA + 0x7e8u, 4u), W32(GPA + 0x7e8u, 5u),
    R32(STATS + 0x1cu, UINT32_MAX), W32(STATS + 0x1cu, 0u),
    R32(GPA + 0x7e0u, TABLEA), R16(TABLEA + 0x7ffeu, 0xffffu),
    W16(INDEX, 0u), RELEASE
};

static const struct event empty_with_stats[] = {
    PREFIX(0xau, GPA, 0xbu, STATS),
    R32(STATS + 0x20u, 17u), W32(STATS + 0x20u, 18u), RELEASE
};

static const struct event empty_at_wrap_no_stats[] = {
    PREFIX(0x3fffu, GPB, 0u, 0u), RELEASE
};

static void run(const char *name, const struct event *events, size_t n,
                int32_t expected)
{
    case_name = name;
    script = events;
    length = n;
    pos = 0;
    CHECK(w19_secondary_pop() == expected);
    CHECK(pos == length);
}

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

int main(void)
{
    run("positive", positive, COUNT(positive), INT32_C(0x1234));
    run("negative without stats", negative_no_stats, COUNT(negative_no_stats),
        -INT32_C(32768));
    run("occupied -1 at wrap", occupied_minus_one_wrap,
        COUNT(occupied_minus_one_wrap), -1);
    run("empty with stats", empty_with_stats, COUNT(empty_with_stats), -1);
    run("empty at wrap without stats", empty_at_wrap_no_stats,
        COUNT(empty_at_wrap_no_stats), -1);
    puts("secondary pop: ordered traces passed");
    return EXIT_SUCCESS;
}
