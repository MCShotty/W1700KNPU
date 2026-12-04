/* Hosted W19 bridge (shared library), plus standalone C-only fixtures. */
#include "routine.h"
#if defined(W22_PROVIDED_W19)
#include "w19.h"
#else
#include "catalog_host_w19.h"
#endif
#include <assert.h>

static _Thread_local struct binding {
    catalog_read_fn read;
    catalog_write_fn write;
    catalog_call_fn call;
} io;

uint32_t catalog_reference_step(uint32_t kind, uint32_t selector,
                                catalog_read_fn read, catalog_write_fn write,
                                catalog_call_fn call)
{
    assert(read && write && call);
    struct binding saved = io;
    io = (struct binding){read, write, call};
    const uint32_t result = fallback_4ff8_model(kind, selector);
    io = saved;
    return result;
}

uint32_t w19_read(uint32_t address, uint32_t width)
{
    return io.read(address, width);
}

void w19_write(uint32_t address, uint32_t width, uint32_t value)
{
    io.write(address, width, value);
}

uint32_t w19_call(uint32_t target, uint32_t argc, uint32_t a0, uint32_t a1,
                  uint32_t a2, uint32_t a3)
{
    return io.call(target, argc, a0, a1, a2, a3, 0u);
}

uint32_t catalog_host_call5(uint32_t target, uint32_t a0, uint32_t a1,
                            uint32_t a2, uint32_t a3, uint32_t a4)
{
    return io.call(target, 5u, a0, a1, a2, a3, a4);
}

#ifndef W22_CATALOG_SHARED
#include <stddef.h>
#include <string.h>

#define LOCK  0x3e901bccu
#define COUNT 0x3e901bd4u
#define TRIES 0x3e901bdcu
#define USED  0x3e901be0u
#define TABLE 0x3e901be4u
#define PTR   0x8401b1f0u
#define BASE  0x3e800000u
#define POOL  0x78000u
#define FULL  (BASE + POOL)
#define CAP   100u
#define END   (TABLE + 8u * CAP)
#define ACQ   0x840064b4u
#define REL   0x8400651cu
#define DIAG  0x840048f4u
#define HIT   0x8401b2f8u
#define START 0x8401b32cu
#define QUOTA 0x8401b2acu

static uint8_t meta[END - LOCK];
static const uint32_t roots[] = {0x84080000u, 0x84081000u}; /* synthetic, not ROM */
static struct row {
    uint32_t kind, tag, size;
} defs[2][129];
static uint32_t ndefs[2];
static struct event {
    uint32_t target, n, args[5];
} events[8];
static size_t nevents;

static uint32_t selector(uint32_t kind)
{
    assert(kind <= 0xffu);
    return kind <= 0x80u ? CATALOG_LOWER : CATALOG_UPPER;
}

static void define(uint32_t kind, uint32_t tag, uint32_t size)
{
    uint32_t g = selector(kind);
    assert(ndefs[g] < 129u);
    defs[g][ndefs[g]++] = (struct row){kind, tag, size};
}

static int meta_lane(uint32_t addr, uint32_t width)
{
    if (addr == COUNT || addr == TRIES || addr == USED)
        return width == 4u;
    if (addr < TABLE || addr >= END)
        return 0;
    const uint32_t lane = (addr - TABLE) % 8u;
    return (lane == 0u && width == 2u) || (lane == 4u && width == 4u);
}

static uint32_t word(uint32_t addr, uint32_t width)
{
    uint32_t value = 0u;
    for (uint32_t i = 0; i < width; ++i)
        value |= (uint32_t)meta[addr - LOCK + i] << (8u * i);
    return value;
}

static void put(uint32_t addr, uint32_t width, uint32_t value)
{
    for (uint32_t i = 0; i < width; ++i)
        meta[addr - LOCK + i] = (uint8_t)(value >> (8u * i));
}

static uint32_t load(uint32_t addr, uint32_t width)
{
    if (meta_lane(addr, width))
        return word(addr, width);
    for (uint32_t g = 0; g < 2u; ++g) {
        if (addr == PTR + 8u * g && width == 4u)
            return roots[g];
        if (addr < roots[g] || addr - roots[g] >= 8u * (ndefs[g] + 1u))
            continue;
        const uint32_t off = addr - roots[g], index = off / 8u, lane = off % 8u;
        if (lane == 0u && width == 2u)
            return index == ndefs[g] ? 0xffffu : defs[g][index].kind;
        assert(index < ndefs[g]);
        if (lane == 2u && width == 1u)
            return defs[g][index].tag;
        if (lane == 4u && width == 4u)
            return defs[g][index].size;
        break;
    }
    assert(0 && "unexpected fixture load");
    return 0xffffu;
}

static void emit(struct event ev)
{
    assert(nevents < sizeof(events) / sizeof(events[0]));
    events[nevents++] = ev;
}

static void store(uint32_t addr, uint32_t width, uint32_t value)
{
    assert(meta_lane(addr, width));
    emit((struct event){addr, width, {value}});
    put(addr, width, value);
}

static uint32_t helper(uint32_t target, uint32_t argc, uint32_t a0, uint32_t a1,
                       uint32_t a2, uint32_t a3, uint32_t a4)
{
    emit((struct event){target, argc, {a0, a1, a2, a3, a4}});
    return 0u;
}

static void expect(size_t i, struct event ev)
{
    assert(i < nevents);
    assert(events[i].target == ev.target && events[i].n == ev.n);
    assert(!memcmp(events[i].args, ev.args, sizeof(ev.args)));
}
#define EVENT(i, target, n, ...) expect((i), (struct event){(target), (n), {__VA_ARGS__}})

static void fresh(void)
{
    memset(meta, 0, sizeof(meta));
    memset(ndefs, 0, sizeof(ndefs));
    for (uint32_t i = 0; i < CAP; ++i)
        put(TABLE + i * 8u + 2u, 2u, 0x5aa5u); /* fixture padding canary */
}

static void state(uint32_t count, uint32_t used, uint32_t tries)
{
    assert(word(COUNT, 4u) == count && word(USED, 4u) == used);
    assert(word(TRIES, 4u) == tries);
    for (uint32_t i = 0; i < CAP; ++i)
        assert(word(TABLE + i * 8u + 2u, 2u) == 0x5aa5u);
}

static uint32_t call(uint32_t kind)
{
    nevents = 0;
    return catalog_reference_step(kind, selector(kind), load, store, helper);
}

static void committed(uint32_t kind, uint32_t address, uint32_t used)
{
    const uint32_t count = word(COUNT, 4u), tries = word(TRIES, 4u);
    const uint32_t slot = TABLE + count * 8u;
    assert(count < CAP && call(kind) == address);
    assert(nevents == 7u);
    EVENT(0, ACQ, 1u, LOCK);
    EVENT(1, TRIES, 4u, tries + 1u);
    EVENT(2, slot, 2u, kind);
    EVENT(3, slot + 4u, 4u, address);
    EVENT(4, USED, 4u, used);
    EVENT(5, COUNT, 4u, count + 1u);
    EVENT(6, REL, 1u, LOCK);
    assert(word(slot, 2u) == kind && word(slot + 4u, 4u) == address);
    state(count + 1u, used, tries + 1u);
}

static void hit(uint32_t kind, uint32_t address)
{
    uint8_t before[sizeof(meta)];
    memcpy(before, meta, sizeof(before));
    assert(call(kind) == address && nevents == 3u);
    EVENT(0, ACQ, 1u, LOCK);
    EVENT(1, DIAG, 3u, HIT, kind, address);
    EVENT(2, REL, 1u, LOCK);
    assert(!memcmp(before, meta, sizeof(before)));
}

static void zero_size(void)
{
    fresh();
    define(1u, 0u, 4u);
    define(0x81u, 1u, 0u);
    define(2u, 0u, 4u);
    committed(1u, BASE, 4u);
    committed(0x81u, BASE + 16u, 16u); /* alignment advances cursor, not payload */
    hit(0x81u, BASE + 16u);
    committed(2u, BASE + 32u, 36u);
    state(3u, 36u, 3u);
}

static void missing_definition(void)
{
    fresh();
    define(1u, 0u, 4u);
    committed(1u, BASE, 4u);
    committed(2u, 0u, 0u); /* synthetic sentinel miss; no subsequent placement */
    hit(2u, 0u);
    state(2u, 0u, 2u);
}

static void start_refusal(uint32_t tries)
{
    uint8_t before[sizeof(meta)];
    memcpy(before, meta, sizeof(before));
    state(2u, POOL, tries);
    assert(call(2u) == FULL && nevents == 4u);
    EVENT(0, ACQ, 1u, LOCK);
    EVENT(1, TRIES, 4u, tries + 1u);
    EVENT(2, DIAG, 5u, START, 2u, POOL, 2u, FULL);
    EVENT(3, REL, 1u, LOCK);
    state(2u, POOL, tries + 1u);
    assert(!memcmp(before, meta, TRIES - LOCK));
    assert(!memcmp(before + (USED - LOCK), meta + (USED - LOCK), END - USED));
}

static void start_and_width(void)
{
    fresh();
    define(1u, 0u, 4u);
    define(0x81u, 0u, POOL - 32u);
    define(2u, 0u, 32u);
    committed(1u, BASE, 4u);
    committed(0x81u, BASE + 32u, POOL);
    for (uint32_t tries = 2u; tries <= 0xffu; ++tries)
        start_refusal(tries); /* natural carry beyond 8 bits */
    hit(0x81u, BASE + 32u);
    /* C-only fast-forward of repeated identical, bounded refusals: every
     * transition leaves all lanes except the 32-bit attempt word fixed. */
    put(TRIES, 4u, UINT32_MAX);
    start_refusal(UINT32_MAX);
    start_refusal(0u);
}

static void quota(void)
{
    fresh();
    for (uint32_t k = 1u; k <= CAP + 1u; ++k)
        define(k, 0u, k == CAP ? POOL - (CAP - 1u) * 32u : 32u);
    for (uint32_t k = 1u; k <= CAP; ++k)
        committed(k, BASE + (k - 1u) * 32u, k == CAP ? POOL : k * 32u);
    uint8_t before[sizeof(meta)];
    memcpy(before, meta, sizeof(before));
    const uint32_t requests[] = {1u, CAP + 1u}; /* quota precedes even a hit */
    for (size_t i = 0; i < sizeof(requests) / sizeof(requests[0]); ++i) {
        assert(call(requests[i]) == FULL && nevents == 3u);
        EVENT(0, ACQ, 1u, LOCK);
        EVENT(1, REL, 1u, LOCK);
        EVENT(2, DIAG, 4u, QUOTA, requests[i], POOL, CAP);
        assert(!memcmp(before, meta, sizeof(before)));
    }
    state(CAP, POOL, CAP);
}

int main(int argc, char **argv)
{
    if (argc == 1) {
        zero_size(); missing_definition(); start_and_width(); quota();
        return 0;
    }
    if (argc != 2)
        return 2;
    if (!strcmp(argv[1], "zero")) zero_size();
    else if (!strcmp(argv[1], "missing")) missing_definition();
    else if (!strcmp(argv[1], "start-width")) start_and_width();
    else if (!strcmp(argv[1], "quota")) quota();
    else return 2;
    return 0;
}
#endif
