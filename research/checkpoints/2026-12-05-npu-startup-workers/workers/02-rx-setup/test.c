/* W19_HOSTED only. Integer firmware addresses are keys, never host pointers. */
#include "routine.h"
#include "w19.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CONTROL 0x1fb54710u
#define ENABLE  0x1fb50a04u
#define BASES   0x3e901f28u
#define POOL    0x3e902ab8u
#define FAILED  0x3e9046d4u
#define FILLED  0x3e9046dcu
#define SLOTS   2048u
#define WORDS   (8u * SLOTS)

static const struct { uint32_t address, value; } seeds[] = {
    {CONTROL, 0x2571cc81u}, {ENABLE, 0x5a018072u},
    {0x1fb50900u, 0xdeadbeefu}, {0x1fb50904u, 0xa5a5ffffu},
    {0x1fb50908u, 0xdecafbadu}, {0x1fb5090cu, 0x21u},
    {0x1fb50910u, 0xcafebabeu}, {0x1fb50914u, 0x7ffbbabau},
    {0x1fb50918u, 0xaabbccddu}, {0x1fb5091cu, 0x53u},
    {BASES, 0u}, {BASES + 4u, 0u}, {POOL, 0u},
    {FAILED, UINT32_MAX - 1u}, {FILLED, UINT32_MAX - 2u}
};
#define CELLS (sizeof seeds / sizeof seeds[0])

static uint32_t cells[CELLS], descriptors[WORDS], expected_desc[WORDS];
static uint32_t mapped_base;

enum kind { READ, WRITE, CALL };
struct event {
    enum kind kind;
    uint32_t address, value;
    unsigned width_or_argc;
    uint32_t args[3];
    uint32_t effect_address, effect_value;
};

static struct event events[8u * SLOTS + 32u];
static size_t position, length;
static const char *scenario;

#define CHECK(p) do { \
    if (!(p)) { \
        fprintf(stderr, "%s: event %zu/%zu, line %d: %s\n", \
                scenario, position, length, __LINE__, #p); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static uint32_t *word_at(uint32_t address)
{
    for (size_t i = 0; i < CELLS; ++i)
        if (address == seeds[i].address)
            return &cells[i];

    /* Both synthetic software aliases refer to the same descriptor bank. */
    const uint32_t offset = (address & 0x1fffffffu) - mapped_base;
    CHECK(offset % 4u == 0u && offset / 4u < WORDS);
    return &descriptors[offset / 4u];
}

static struct event *want(enum kind kind, uint32_t address, unsigned n, uint32_t value)
{
    CHECK(length < sizeof events / sizeof events[0]);
    struct event *e = &events[length++];
    *e = (struct event){.kind = kind, .address = address, .value = value, .width_or_argc = n};
    return e;
}

#define R(a, v) want(READ, (a), 4u, (v))
#define W(a, v) want(WRITE, (a), 4u, (v))

static struct event *helper(uint32_t address, unsigned argc, uint32_t result,
                            uint32_t a0, uint32_t a1, uint32_t a2)
{
    struct event *e = want(CALL, address, argc, result);
    e->args[0] = a0;
    e->args[1] = a1;
    e->args[2] = a2;
    return e;
}

static void during_call(struct event *e, uint32_t address, uint32_t value)
{
    e->effect_address = address;
    e->effect_value = value;
}

static const struct event *take(enum kind kind, uint32_t address, unsigned n)
{
    CHECK(position < length);
    const struct event *e = &events[position];
    CHECK(e->kind == kind && e->address == address && e->width_or_argc == n);
    ++position;
    return e;
}

uint32_t w19_read(uint32_t address, unsigned width)
{
    const struct event *e = take(READ, address, width);
    const uint32_t value = *word_at(address);
    CHECK(value == e->value);
    return value;
}

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    const struct event *e = take(WRITE, address, width);
    CHECK(value == e->value);
    *word_at(address) = value;
}

uint32_t w19_call(uint32_t address, unsigned argc, uint32_t a0, uint32_t a1,
                  uint32_t a2, uint32_t a3)
{
    const struct event *e = take(CALL, address, argc);
    if (argc > 0u) CHECK(a0 == e->args[0]);
    if (argc > 1u) CHECK(a1 == e->args[1]);
    if (argc > 2u) CHECK(a2 == e->args[2]);
    (void)a3;
    if (e->effect_address != 0u)
        *word_at(e->effect_address) = e->effect_value;
    return e->value;
}

static void expect_rmw(uint32_t address, uint32_t retain, uint32_t bits)
{
    const uint32_t old = *word_at(address);
    R(address, old);
    W(address, (old & retain) | bits);
}

static int busy_slot(uint32_t slot)
{
    return slot == 0u || slot == 437u || slot == 1023u || slot == 1024u || slot == 1205u;
}

static void run_case(const char *name, uint32_t raw_base, unsigned waits,
                     uint32_t capacity, int mixed)
{
    scenario = name;
    position = length = 0;
    mapped_base = raw_base & 0x1fffffffu;
    for (size_t i = 0; i < CELLS; ++i)
        cells[i] = seeds[i].value;
    for (uint32_t i = 0; i < WORDS; ++i)
        descriptors[i] = expected_desc[i] = 0xf1359000u ^ (0x10203u * i);

    uint32_t pool = 0x41200000u;
    if (waits == 0u)
        *word_at(POOL) = pool;

    expect_rmw(CONTROL, UINT32_MAX, 0x80000000u);
    helper(0x84005200u, 1u, raw_base, 0x182u, 0u, 0u);
    W(0x1fb50900u, raw_base % 0x20000000u);
    expect_rmw(0x1fb50904u, ~0x1fffu, 1024u);
    W(0x1fb50910u, (raw_base + 32768u) % 0x20000000u);
    expect_rmw(0x1fb50914u, ~0x1fffu, 1024u);
    for (unsigned i = 0; i < waits; ++i) {
        R(POOL, 0u);
        struct event *delay = helper(0x8400420au, 1u, 0x21u, 100u, 0u, 0u);
        if (i + 1u == waits)
            during_call(delay, POOL, pool);
    }
    R(POOL, pool);

    uint32_t filled = *word_at(FILLED), failed = *word_at(FAILED);
    uint32_t next_id = 0, busy_calls = 0, empty_calls = 0;
    for (uint32_t ring = 0; ring < 2u; ++ring) {
        const uint32_t sw = BASES + ring * 4u;
        const uint32_t reg = 0x1fb50900u + ring * 16u;
        uint32_t visible_base = raw_base + ring * 32768u;
        W(sw, visible_base);
        for (uint32_t index = 0; index < 1024u; ++index) {
            const uint32_t flat = ring * 1024u + index;
            if (index != 0u)
                R(sw, visible_base);
            const uint32_t d = visible_base + index * 32u;

            /* Busy does not use an ID. Once exhausted, the fixture stays empty. */
            const int busy = mixed && busy_slot(flat);
            if (busy || next_id == capacity) {
                if (busy) ++busy_calls;
                else ++empty_calls;
                helper(0x84004c16u, 0u, UINT32_MAX, 0u, 0u, 0u);
                R(FAILED, failed);
                W(FAILED, ++failed);
                struct event *log = helper(0x840048f4u, 3u, 0x50u, 0x8401bc24u, UINT32_MAX, index);
                if (mixed && index == 0u) {
                    visible_base ^= 0x40000000u;
                    during_call(log, sw, visible_base);
                }
                continue;
            }

            const uint32_t id = next_id++;
            struct event *alloc = helper(0x84004c16u, 0u, id, 0u, 0u, 0u);
            if (mixed && index == 1u) {
                /* This call changes the next base, not the current slot address. */
                visible_base ^= 0x40000000u;
                during_call(alloc, sw, visible_base);
            } else if (mixed && flat == 438u) {
                /* Both packet regions are valid test inputs; neither is accessed. */
                pool = 0x48300000u;
                during_call(alloc, POOL, pool);
            }
            uint32_t *image = &expected_desc[flat * 8u];
            R(POOL, pool);
            R(d + 4u, image[1]);
            R(FILLED, filled);
            image[1] = (((image[1] >> 16) & 0x7fffu) << 16) + 2048u;
            image[2] = 0x80000000u + (pool + id * 2048u) % 0x40000000u;
            W(d + 8u, image[2]);
            W(FILLED, ++filled);
            W(d + 4u, image[1]);
        }
        W(reg + 8u, 1023u);
        W(reg + 12u, 0u);
    }
    expect_rmw(ENABLE, UINT32_MAX, 4u);

    CHECK(next_id == (capacity < SLOTS ? capacity : SLOTS));
    CHECK(busy_calls == (mixed ? 5u : 0u));
    CHECK(empty_calls == SLOTS - next_id - busy_calls);
    CHECK(w19_rx_setup_9fc8() == 0u);
    CHECK(position == length);
    CHECK(*word_at(FILLED) == filled && *word_at(FAILED) == failed);
    CHECK(memcmp(descriptors, expected_desc, sizeof descriptors) == 0);
}

int main(void)
{
    run_case("all filled", 0x3e890000u, 0u, 8192u, 0);
    run_case("delayed, empty", 0x7e8a0000u, 3u, 0u, 0);
    run_case("transient busy, then depletion", 0x3e8a0000u, 0u, 1500u, 1);
    puts("RX setup: ordered traces and complete descriptor images match");
    return EXIT_SUCCESS;
}
