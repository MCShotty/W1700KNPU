#ifndef W19_HOSTED
#error "Build the hosted test with -DW19_HOSTED"
#endif

#include "routine.h"
#include "w19.h"

#include <setjmp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DMA_BASE 0x46000000u
#define HW_BASE 0xb8000000u
#define ARGS 0x47000000u
#define OUT (ARGS + 0x11u)
#define FLAG 0x3e9046f5u
#define WAITING 0u
#define OFFERED 0x80000000u

static uint8_t globals[0x5000], dma_bytes[0x6000], hw_bytes[0x30000];
static uint8_t args[0x20], reg_bytes[0x20];
static const struct region {
    uint32_t base;
    uint8_t *bytes;
    size_t size;
} memory[] = {
    {0x3e900000u, globals, sizeof globals},
    {DMA_BASE, dma_bytes, sizeof dma_bytes},
    {HW_BASE, hw_bytes, sizeof hw_bytes},
    {ARGS, args, sizeof args},
    {0x48000000u, reg_bytes, sizeof reg_bytes},
};

static const struct fixture_band {
    uint32_t dma_ptr, hw_ptr, cursor, stat_ptr, reg_ptr, format;
    uint32_t dma, hw, stat, regs, slots;
} band[2] = {
    {0x3e9021ecu, 0x3e901f38u, 0x3e903978u, 0x3e901f04u, 0x3e904700u, 0x8401ce74u,
     DMA_BASE, HW_BASE, 0x3e903000u, 0x48000000u, 512u},
    {0x3e90459cu, 0x3e902abcu, 0x3e9021f4u, 0x3e901f18u, 0x3e9046fcu, 0x8401ce98u,
     DMA_BASE + 0x2000u, HW_BASE + 0x10000u, 0x3e903200u, 0x48000010u, 1024u},
};

static const struct sample {
    uint32_t m0, m2, packet, length, id;
    uint32_t hw24, hw20, hw28;
} sample[2] = {
    {0x35ffc000u, 0xed000000u, 0x9301a800u, 120u, 0x35u,
     0x00210d6du, 0x00350184u, 0x0fff0008u},
    {0x16a94000u, 0x5b000000u, 0x93109000u, 1500u, 0x212u,
     0x0021055bu, 0x02120180u, 0x02a50008u},
};

enum op { READ, WRITE, LOG, OFFER, CUT };
static struct event {
    enum op op;
    uint32_t address, value, y, z;
    unsigned width;
} script[18000];
static size_t used, pos;
static const char *case_name;
static jmp_buf cutoff;
static int cut_enabled;

static _Noreturn void fail(const char *check, int line)
{
    fprintf(stderr, "%s: script position %zu, line %d: %s\n",
            case_name, pos, line, check);
    exit(EXIT_FAILURE);
}

#define CHECK(p) do { if (!(p)) fail(#p, __LINE__); } while (0)

static uint8_t *locate(uint32_t address, unsigned width)
{
    CHECK(width == 1u || width == 2u || width == 4u);
    CHECK(address % width == 0u);
    for (size_t i = 0; i < sizeof memory / sizeof memory[0]; ++i) {
        const struct region *r = &memory[i];
        if (address >= r->base) {
            uint32_t off = address - r->base;
            if (off < r->size && width <= r->size - off)
                return r->bytes + off;
        }
    }
    fail("unmapped model address", __LINE__);
}

static uint32_t get(uint32_t address, unsigned width)
{
    const uint8_t *p = locate(address, width);
    uint32_t value = 0u;
    for (unsigned i = 0; i < width; ++i)
        value |= (uint32_t)p[i] << (8u * i);
    return value;
}

static void put(uint32_t address, unsigned width, uint32_t value)
{
    uint8_t *p = locate(address, width);
    for (unsigned i = 0; i < width; ++i)
        p[i] = (uint8_t)(value >> (8u * i));
}

static void add(enum op op, uint32_t address, unsigned width, uint32_t value)
{
    CHECK(used < sizeof script / sizeof script[0]);
    script[used++] = (struct event){op, address, value, 0u, 0u, width};
}

static const struct event *take(enum op op, uint32_t address, unsigned width)
{
    while (pos < used && script[pos].op == OFFER) {
        /* Prearranged availability for a withheld fixture slot, not a guest
         * store, completion, or change to an already published descriptor. */
        const struct event *e = &script[pos++];
        CHECK(e->width == 4u && e->value == OFFERED);
        CHECK(get(e->address, 4u) == WAITING);
        put(e->address, 4u, e->value);
    }
    CHECK(pos < used);
    const struct event *e = &script[pos++];
    CHECK(e->address == address && e->width == width);
    if (e->op == CUT) {
        CHECK(cut_enabled && op == READ);
        longjmp(cutoff, 1); /* stop before the read, not a routine return */
    }
    CHECK(e->op == op);
    return e;
}

uint32_t w19_read(uint32_t address, unsigned width)
{
    const struct event *e = take(READ, address, width);
    uint32_t value = get(address, width);
    CHECK(e->value == value);
    return value;
}

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    CHECK(take(WRITE, address, width)->value == value);
    put(address, width, value);
}

uint32_t w19_call(uint32_t address, unsigned argc,
                  uint32_t x, uint32_t y, uint32_t z, uint32_t t)
{
    const struct event *e = take(LOG, address, argc);
    CHECK(e->value == x && e->y == y && e->z == z);
    (void)t;
    return 31u; /* unused logger return, not a modeled native logger */
}

void w19_fence(void)
{
    fail("unexpected fence", __LINE__);
}

static void increment(const struct fixture_band *b, uint32_t offset, uint32_t old)
{
    add(READ, b->stat_ptr, 4u, b->stat);
    add(READ, b->stat + offset, 4u, old);
    add(WRITE, b->stat + offset, 4u, old + 1u);
}

static uint32_t invoke(const struct sample *p)
{
    return w23_band_forward(p->packet, p->length, p->id, ARGS, OUT);
}

static void run_prefix(const struct sample *p)
{
    cut_enabled = 1;
    if (setjmp(cutoff) == 0) {
        (void)invoke(p);
        fail("returned before the prefix cutoff", __LINE__);
    }
    cut_enabled = 0;
}

static void run(const char *name, unsigned selected, uint32_t index,
                unsigned current_waits, unsigned next_waits, int prefix)
{
    case_name = name;
    used = pos = 0;
    const struct fixture_band *b = &band[selected];
    const struct sample *p = &sample[selected];
    CHECK(index < b->slots && current_waits <= 1000u);
    CHECK(!prefix || (current_waits == 1000u && next_waits == 0u));
    uint32_t next = index + 1u == b->slots ? 0u : index + 1u;
    uint32_t d = b->dma + 16u * index, nd = b->dma + 16u * next;
    uint32_t h = b->hw + 128u * index;
    uint32_t bus_address = 0x18000000u + (h - HW_BASE);
    uint32_t dma_index = index == 0u ? b->slots - 1u : index - 1u;

    for (size_t i = 0; i < sizeof memory / sizeof memory[0]; ++i)
        memset(memory[i].bytes, 0, memory[i].size);
    for (unsigned i = 0; i < 2u; ++i) {
        const struct fixture_band *f = &band[i];
        put(f->dma_ptr, 4u, f->dma);
        put(f->hw_ptr, 4u, f->hw);
        put(f->cursor, 2u, i == selected ? index : 9u);
        put(f->stat_ptr, 4u, f->stat);
        put(f->reg_ptr, 4u, f->regs);
        put(f->stat + 0x158u, 4u, UINT32_MAX);
        put(f->stat + 0x188u, 4u, 19u);
        put(f->stat + 0x180u, 4u, 7u);
    }
    put(b->regs + 8u, 4u, index);
    put(b->regs + 0xcu, 4u, dma_index);
    put(ARGS, 4u, p->m0);
    put(ARGS + 8u, 4u, p->m2);
    put(OUT - 1u, 4u, 0x6c5b4a39u);
    put(d + 4u, 4u, current_waits == 0u ? OFFERED : WAITING);
    put(nd + 4u, 4u, !prefix && next_waits == 0u ? OFFERED : WAITING);

    for (unsigned lap = 0; lap <= current_waits; ++lap) {
        int available = lap == current_waits && !prefix;
        if (available && lap != 0u)
            add(OFFER, d + 4u, 4u, OFFERED);
        add(READ, ARGS, 4u, p->m0);
        add(READ, ARGS + 8u, 4u, p->m2);
        add(READ, b->dma_ptr, 4u, b->dma);
        add(READ, b->hw_ptr, 4u, b->hw);
        add(READ, b->cursor, 2u, index);
        add(WRITE, OUT, 1u, selected);
        add(READ, d + 4u, 4u, available ? OFFERED : WAITING);
        if (lap == current_waits)
            break;
        add(READ, FLAG, 1u, 0u);
        if (lap == 0u || lap == 999u) {
            add(READ, b->reg_ptr, 4u, b->regs);
            add(READ, b->regs + 0xcu, 4u, dma_index);
            add(LOG, 0x840048f4u, 3u, b->format);
            script[used - 1u].y = index;
            script[used - 1u].z = dma_index;
        }
        increment(b, 0x158u, UINT32_MAX + lap);
    }

    if (prefix) {
        /* The 1001st current poll still lacks availability. Check that the
         * budget exits the current loop, but do not begin the lookahead. */
        add(CUT, b->dma_ptr, 4u, 0u);
        run_prefix(p);
    } else {
        for (unsigned lap = 0; lap <= next_waits; ++lap) {
            int available = lap == next_waits;
            if (available && lap != 0u)
                add(OFFER, nd + 4u, 4u, OFFERED);
            add(READ, b->dma_ptr, 4u, b->dma);
            add(READ, nd + 4u, 4u, available ? OFFERED : WAITING);
            if (available)
                break;
            add(READ, FLAG, 1u, 0u);
            increment(b, 0x188u, 19u + lap);
        }
        add(WRITE, h + 0x24u, 4u, p->hw24);
        add(WRITE, h + 0x20u, 4u, p->hw20);
        add(WRITE, h + 0x28u, 4u, p->hw28);
        add(WRITE, h + 0x30u, 4u, p->packet);
        add(WRITE, h + 0x34u, 4u, p->length);
        add(WRITE, d, 4u, bus_address);
        add(WRITE, d + 8u, 4u, 0u);
        add(WRITE, d + 4u, 4u, 0x40800000u);
        add(READ, d + 4u, 4u, 0x40800000u);
        add(READ, b->cursor, 2u, index);
        add(WRITE, b->cursor, 2u, next);
        CHECK(invoke(p) == 0u);
    }

    CHECK(pos == used);
    CHECK(get(OUT - 1u, 4u) == (0x6c5b0039u | (selected << 8)));
    CHECK(get(h + 0x24u, 4u) == (prefix ? 0u : p->hw24));
    CHECK(get(h + 0x20u, 4u) == (prefix ? 0u : p->hw20));
    CHECK(get(h + 0x28u, 4u) == (prefix ? 0u : p->hw28));
    CHECK(get(h + 0x30u, 4u) == (prefix ? 0u : p->packet));
    CHECK(get(h + 0x34u, 4u) == (prefix ? 0u : p->length));
    CHECK(get(h + 0x2cu, 4u) == 0u);
    CHECK(get(d, 4u) == (prefix ? 0u : bus_address));
    CHECK(get(d + 4u, 4u) == (prefix ? WAITING : 0x40800000u));
    CHECK(get(d + 8u, 4u) == 0u && get(d + 0xcu, 4u) == 0u);
    CHECK(get(nd + 4u, 4u) == (prefix ? WAITING : OFFERED));
    CHECK(get(b->cursor, 2u) == (prefix ? index : next));
    CHECK(get(band[1u - selected].cursor, 2u) == 9u);
    CHECK(get(b->regs + 8u, 4u) == index);
    CHECK(get(FLAG, 1u) == 0u);
    CHECK(get(b->stat + 0x158u, 4u) == UINT32_MAX + current_waits);
    CHECK(get(b->stat + 0x188u, 4u) == 19u + next_waits);
    CHECK(get(b->stat + 0x180u, 4u) == 7u);
}

int main(void)
{
    run("band 0 available, wrap", 0u, 511u, 0u, 0u, 0);
    run("band 1 available, wrap", 1u, 1023u, 0u, 0u, 0);
    run("current offered on final probe", 0u, 28u, 1000u, 1u, 0);
    run("lookahead offered after more than 1000 waits", 1u, 600u, 2u, 1002u, 0);
    run("incomplete current-wait prefix", 1u, 127u, 1000u, 0u, 1);
    puts("w23_band_forward hosted checks passed");
    return 0;
}
