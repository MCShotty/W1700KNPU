/* Hosted build: cc -std=c11 -DW18_HOSTED -Wall -Wextra -Werror tables_init.c test_tables.c -o test_tables */
#include "leaf_io.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define CHECK(expr) do {                                                     \
    if (!(expr)) {                                                           \
        fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #expr); \
        exit(EXIT_FAILURE);                                                  \
    }                                                                        \
} while (0)

#define RAM_BASE UINT32_C(0x3e901f00)
#define LOOKUP_RESULT UINT32_C(0x8123a5c8)

static uint8_t ram[0x2800];

enum event_kind { STORE, CALL };
struct event {
    enum event_kind kind;
    uint32_t addr;  /* Data address for STORE; native target for CALL. */
    unsigned n;    /* Width in bytes or number of meaningful arguments. */
    uint32_t data; /* Store value or first argument; zero for no arguments. */
};
static struct event trace[174];
static size_t used, checked;

static size_t ram_index(uint32_t addr, unsigned width)
{
    CHECK(addr >= RAM_BASE && width <= sizeof(ram) &&
          addr - RAM_BASE <= sizeof(ram) - width);
    return (size_t)(addr - RAM_BASE);
}

static void record(enum event_kind kind, uint32_t addr, unsigned n, uint32_t data)
{
    CHECK(used < COUNT(trace));
    trace[used++] = (struct event){kind, addr, n, data};
}

static void store(uint32_t addr, unsigned width, uint32_t data)
{
    record(STORE, addr, width, data);
    const size_t off = ram_index(addr, width);
    for (unsigned i = 0; i < width; ++i)
        ram[off + i] = (uint8_t)(data >> (8u * i));
}

void w18_write8(uint32_t a, uint8_t v) { store(a, 1, v); }
void w18_write16(uint32_t a, uint16_t v) { store(a, 2, v); }
void w18_write32(uint32_t a, uint32_t v) { store(a, 4, v); }

static _Noreturn void unexpected_read(uint32_t a, unsigned width)
{
    fprintf(stderr, "unexpected %u-byte read at 0x%08" PRIx32 "\n", width, a);
    exit(EXIT_FAILURE);
}

uint8_t w18_read8(uint32_t a) { unexpected_read(a, 1); }
uint32_t w18_read32(uint32_t a) { unexpected_read(a, 4); }

void w18_table_pre(void) { record(CALL, 0x8400b928, 0, 0); }
void w18_table_mode(uint32_t mode) { record(CALL, 0x8400a364, 1, mode); }
void w18_table_post(void) { record(CALL, 0x8400baae, 0, 0); }

uint32_t w18_lookup_id(uint32_t selector)
{
    record(CALL, 0x84005200, 1, selector);
    return LOOKUP_RESULT;
}

static void expect(enum event_kind kind, uint32_t addr, unsigned n, uint32_t data)
{
    CHECK(checked < used);
    const struct event *got = &trace[checked];
    if (got->kind != kind || got->addr != addr || got->n != n || got->data != data) {
        fprintf(stderr,
                "event %zu: got %s(0x%08" PRIx32 ",%u,0x%08" PRIx32
                "), expected %s(0x%08" PRIx32 ",%u,0x%08" PRIx32 ")\n",
                checked, got->kind == STORE ? "w" : "call", got->addr,
                got->n, got->data, kind == STORE ? "w" : "call", addr, n, data);
        exit(EXIT_FAILURE);
    }
    ++checked;
}

/* First address, byte stride, width, and value of each store in d252..d276. */
static const struct lane {
    uint32_t first, stride;
    unsigned width;
    uint32_t value;
} lanes[] = {
    {0x3e90461c, 1, 1, 0},
    {0x3e9045e8, 1, 1, 0},
    {0x3e9029f8, 8, 4, 0}, {0x3e9029fc, 8, 4, 0},
    {0x3e901f50, 8, 4, 0}, {0x3e901f54, 8, 4, 0},
    {0x3e9045a4, 4, 4, 0},
    {0x3e903910, 4, 4, 0},
    {0x3e902cd0, 1, 1, 0xff},
    {0x3e9045fc, 1, 1, 0xff},
};

/* Nearest untouched bytes on both sides of each table or scalar group. */
static const uint32_t guards[] = {
    0x3e90461b, 0x3e90462c,
    0x3e9045e7, 0x3e9045f8,
    0x3e9029f7, 0x3e902a78,
    0x3e901f4f, 0x3e901fd0,
    0x3e9045a3, 0x3e9045e5, /* 0x3e9045e4 is the prefix byte store. */
    0x3e90390f, 0x3e903950,
    0x3e902ccf, 0x3e902ce0,
    0x3e9045fb, 0x3e90460c,
    0x3e90396a, 0x3e90396c,
    0x3e901fd7, 0x3e901fd9,
    0x3e9021ef, 0x3e9021f2,
    0x3e904587, 0x3e90458c,
    0x3e9021df, 0x3e9021e8,
    0x3e902a83, 0x3e902a88,
    0x3e902abf, 0x3e902ac4,
};
_Static_assert(COUNT(guards) <= 32, "distinct canary bytes in 0x30..0x4f");

static uint8_t canary(size_t i) { return (uint8_t)(0x30u + i); }

int main(void)
{
    memset(ram, 0x6d, sizeof(ram));
    for (size_t i = 0; i < COUNT(guards); ++i)
        ram[ram_index(guards[i], 1)] = canary(i);

    const uint32_t result = w18_tables_init();
    CHECK(used == COUNT(trace));

    expect(STORE, 0x3e90396b, 1, 0);
    expect(STORE, 0x3e901fd8, 1, 0);
    expect(STORE, 0x3e9045e4, 1, 0);
    expect(STORE, 0x3e9021f0, 2, 3);
    expect(STORE, 0x3e90396b, 1, 1);
    for (uint32_t row = 0; row < 16; ++row) {
        for (size_t i = 0; i < COUNT(lanes); ++i) {
            const struct lane *p = &lanes[i];
            expect(STORE, p->first + row * p->stride, p->width, p->value);
        }
    }

    expect(CALL, 0x8400b928, 0, 0);
    expect(CALL, 0x8400a364, 1, 2);
    expect(STORE, 0x3e904588, 4, 0);
    expect(STORE, 0x3e9021e0, 4, 0x1a);
    expect(STORE, 0x3e9021e4, 4, 0);
    expect(STORE, 0x3e902a84, 4, 0);
    expect(CALL, 0x8400baae, 0, 0);
    expect(CALL, 0x84005200, 1, 0x109);
    expect(STORE, 0x3e902ac0, 4, LOOKUP_RESULT);
    CHECK(checked == used);

    CHECK(result == LOOKUP_RESULT);
    CHECK(ram[ram_index(0x3e90396b, 1)] == 1);
    const size_t slot = ram_index(0x3e902ac0, 4);
    for (unsigned i = 0; i < 4; ++i)
        CHECK(ram[slot + i] == (uint8_t)(LOOKUP_RESULT >> (8u * i)));
    for (size_t i = 0; i < COUNT(guards); ++i)
        CHECK(ram[ram_index(guards[i], 1)] == canary(i));
    return EXIT_SUCCESS;
}
