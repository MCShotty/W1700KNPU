#ifndef W18_HOSTED
#error "Build both aux_init.c and test_aux.c with -DW18_HOSTED"
#endif
#include "leaf_io.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { SLOTS = 2048, STRIDE = 32, RING_BYTES = SLOTS * STRIDE, GUARD = 32 };
enum action { READ, WRITE, CALL };

/* x/y are width in bytes and data for I/O; x/y/z are arguments for calls. */
struct event {
    enum action op;
    uint32_t address, x, y, z;
};

struct fixture {
    uint32_t base, base_field, final_read, final_write;
    unsigned seed;
};

/* Complementary final inputs exercise both values of every bit in the mask. */
static const struct fixture fixtures[] = {
    {0xf1234000u, 0x11234000u, 0xc6a6b7e5u, 0xc6bb01e5u, 0x25u},
    {0xc5678000u, 0x05678000u, 0x3959481au, 0x3959011au, 0x91u},
};

static const uint32_t ctrl_addr = 0x1fb50a04u;
static const uint32_t final_addr = 0x1fb50fe8u;
/* The next sample need not retain even the preceding write's enable bits. */
static const struct {
    uint32_t sample, expected_write;
} control_steps[] = {
    {0xa5a50080u, 0xa5a50081u},
    {0x1357020au, 0x1357024au},
    {0x9e246004u, 0x9e246034u},
};

static const struct fixture *active;
static struct event trace[3 * SLOTS + 20];
static size_t used, cursor, control_reads;
static uint32_t control_word, final_word;
static uint8_t image[RING_BYTES + 2 * GUARD];
static uint8_t before[sizeof image];

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "test_aux.c:%d: %s (trace cursor %zu, recorded %zu)\n", \
                __LINE__, #condition, cursor, used); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static void record(enum action op, uint32_t a, uint32_t x, uint32_t y, uint32_t z)
{
    CHECK(used < sizeof trace / sizeof trace[0]);
    trace[used++] = (struct event){op, a, x, y, z};
}

static void expect(enum action op, uint32_t a, uint32_t x, uint32_t y, uint32_t z)
{
    CHECK(cursor < used);
    const struct event *e = &trace[cursor];
    CHECK(e->op == op && e->address == a);
    CHECK(e->x == x && e->y == y && e->z == z);
    ++cursor;
}

static uint32_t image_offset(uint32_t a)
{
    return a - (active->base - GUARD);
}

uint8_t w18_read8(uint32_t a)
{
    const uint32_t off = image_offset(a);
    CHECK(off < sizeof image);
    const uint8_t value = image[off];
    record(READ, a, 1, value, 0);
    return value;
}

uint32_t w18_read32(uint32_t a)
{
    uint32_t value;
    if (a == ctrl_addr) {
        CHECK(control_reads < sizeof control_steps / sizeof control_steps[0]);
        control_word = control_steps[control_reads++].sample;
        value = control_word;
    } else {
        CHECK(a == final_addr);
        value = final_word;
    }
    record(READ, a, 4, value, 0);
    return value;
}

static void store(uint32_t a, unsigned width, uint32_t value)
{
    record(WRITE, a, width, value, 0);
    const uint32_t off = image_offset(a);
    if (off < sizeof image) {
        CHECK(width <= sizeof image - off);
        for (unsigned lane = 0; lane < width; ++lane)
            image[off + lane] = (uint8_t)(value >> (8u * lane));
    } else if (a == ctrl_addr) {
        CHECK(width == 4);
        control_word = value;
    } else if (a == final_addr) {
        CHECK(width == 4);
        final_word = value;
    }
    /* The other write-only registers are checked directly in the trace. */
}

void w18_write8(uint32_t a, uint8_t value) { store(a, 1, value); }
void w18_write16(uint32_t a, uint16_t value) { store(a, 2, value); }
void w18_write32(uint32_t a, uint32_t value) { store(a, 4, value); }

uint32_t w18_lookup_id(uint32_t selector)
{
    record(CALL, 0x84005200u, selector, 0, 0);
    return active->base;
}

void w18_register_irq(uint32_t irq, uint32_t handler, uint32_t mode)
{
    record(CALL, 0x84003254u, irq, handler, mode);
    /* Exercise a register change at the callback boundary; never call handler. */
    final_word = active->final_read;
}

static void check_result(void)
{
    static const uint8_t word_lanes[] = {0xff, 0x87, 0x40, 0x7f};

    expect(CALL, 0x84005200u, 0x181u, 0, 0);
    expect(WRITE, 0x1fb50800u, 4, active->base_field, 0);
    expect(WRITE, 0x1fb50804u, 4, 0x800u, 0);
    expect(WRITE, 0x3e901f34u, 4, 0x7f4087ffu, 0);
    expect(WRITE, 0x3e901f1cu, 4, active->base, 0);

    for (size_t i = 0; i < SLOTS; ++i) {
        const uint32_t a = active->base + (uint32_t)(i * STRIDE);
        const size_t off = GUARD + i * STRIDE;
        const uint8_t input_flag = before[off + 7u];
        const uint8_t output_flag = (uint8_t)(128u + input_flag % 64u);
        expect(READ, a + 7u, 1, input_flag, 0);
        expect(WRITE, a + 20u, 4, 0x7f4087ffu, 0);
        expect(WRITE, a + 7u, 1, output_flag, 0);

        for (size_t lane = 0; lane < STRIDE; ++lane) {
            uint8_t expected = before[off + lane];
            if (lane == 7u)
                expected = output_flag;
            else if (lane >= 20u && lane < 24u)
                expected = word_lanes[lane - 20u];
            CHECK(image[off + lane] == expected);
        }
    }
    CHECK(memcmp(image, before, GUARD) == 0);
    CHECK(memcmp(image + GUARD + RING_BYTES, before + GUARD + RING_BYTES, GUARD) == 0);

    expect(WRITE, 0x1fb50808u, 4, 0u, 0);
    expect(WRITE, 0x3e9046c8u, 4, 0x7ffu, 0);
    expect(WRITE, 0x1fb50a2cu, 4, 0x01010101u, 0);
    expect(WRITE, 0x1fb50a28u, 4, 1u, 0);
    for (size_t i = 0; i < sizeof control_steps / sizeof control_steps[0]; ++i) {
        expect(READ, ctrl_addr, 4, control_steps[i].sample, 0);
        expect(WRITE, ctrl_addr, 4, control_steps[i].expected_write, 0);
    }
    CHECK(control_word == control_steps[2].expected_write);

    expect(CALL, 0x84003254u, 0x5fu, 0x84008f6eu, 1u);
    expect(WRITE, 0x1fb52230u, 4, 3u, 0);
    expect(WRITE, 0x1fb521f0u, 4, 0x80048004u, 0);
    expect(READ, final_addr, 4, active->final_read, 0);
    expect(WRITE, final_addr, 4, active->final_write, 0);
    CHECK(final_word == active->final_write);
    CHECK(cursor == used);
}

static void run(const struct fixture *f)
{
    active = f;
    used = cursor = control_reads = 0;
    control_word = 0x76543210u;
    final_word = 0x2468ace0u; /* Different from the post-registration sample. */
    for (size_t i = 0; i < sizeof before; ++i)
        before[i] = (uint8_t)(f->seed + 37u * i + 11u * (i / STRIDE) + i / 512u);
    before[GUARD + 7u] = 0x5du;
    before[GUARD + RING_BYTES - STRIDE + 7u] = 0xf2u;
    memcpy(image, before, sizeof image);

    CHECK(w18_aux_init() == 0u);
    check_result();
}

int main(void)
{
    for (size_t i = 0; i < sizeof fixtures / sizeof fixtures[0]; ++i)
        run(&fixtures[i]);
    puts("test_aux: ok");
    return EXIT_SUCCESS;
}
