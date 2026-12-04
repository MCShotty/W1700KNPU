/* cc -std=c11 -O2 -Wall -Wextra -Werror gather_test.c -o gather_test && ./gather_test
 * Scripted accessor traces from e51e..e5ea, e628..e648, e712..e76c.
 * Only this TU replaces accessors; no fixed-address I/O or hardware services.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include "stage.h"

enum op { R8, R16, R32, W8, W16, W32, DELAY };
static struct event { enum op op; uint32_t addr, value; } trace[7u * 65537u + 32u];
static size_t pos, used;
static const char *trial;

static _Noreturn void fail(const char *why)
{
    fprintf(stderr, "%s at %zu/%zu: %s\n", trial, pos, used, why);
    exit(EXIT_FAILURE);
}

static void want(enum op op, uint32_t addr, uint32_t value)
{
    if (used == sizeof trace / sizeof trace[0])
        fail("oversized trace");
    trace[used++] = (struct event){op, addr, value};
}

static uint32_t tap(enum op op, uint32_t addr, uint32_t value)
{
    if (pos == used)
        fail("unexpected extra access");
    const struct event e = trace[pos];
    if (e.op != op || e.addr != addr || (op >= W8 && e.value != value)) {
        fprintf(stderr, "expected (%d,%#" PRIx32 ",%#" PRIx32 "), got (%d,%#" PRIx32 ",%#" PRIx32 ")\n",
                (int)e.op, e.addr, e.value, (int)op, addr, value);
        fail("access kind/address or write/delay value");
    }
    ++pos;
    return e.value;
}

#define rxs_u8(a) ((uint8_t)tap(R8, (a), 0))
#define rxs_u16(a) ((uint16_t)tap(R16, (a), 0))
#define rxs_u32(a) tap(R32, (a), 0)
#define rxs_w8(a, v) ((void)tap(W8, (a), (uint8_t)(v)))
#define rxs_w16(a, v) ((void)tap(W16, (a), (uint16_t)(v)))
#define rxs_w32(a, v) ((void)tap(W32, (a), (v)))
#include "gather.c"

void rxs_delay(uint32_t iterations) { (void)tap(DELAY, 0, iterations); }

enum {
    FIFO_START = 0x42500000, FIFO_PROBE = 0x42501000, FIFO_OTHER = 0x42502000,
    PROBE_BASE = 0x42600000, OWNED_BASE = 0x42601000,
    F17 = 0xd4, F127 = 0x5fc, F0 = 0x08, F1 = 0x14
};
static uint16_t start_head;
static uint32_t probe_word, owned_word;

static void begin(const char *name, uint16_t head, uint32_t off, uint8_t flags)
{
    trial = name;
    pos = used = 0;
    start_head = head;
    probe_word = UINT32_MAX;
    owned_word = 0x31415920u;
    want(R16, RXS_CURSOR, head);
    want(R32, RXS_FIFO, FIFO_START);
    want(R8, FIFO_START + off, flags);
}

static void rmw(uint32_t addr, uint32_t before)
{
    want(R32, addr, before);
    want(W32, addr, before + 1u);
}

static void stat(uint32_t off)
{
    const uint32_t base = 0x42700000u + (off << 12); /* Distinct per offset. */
    want(R32, RXS_STATS, base);
    rmw(base + off, 0x1234ffffu);
}

static void probe(uint32_t fifo, uint32_t off, unsigned owner)
{
    want(R32, RXS_STATS, PROBE_BASE);
    want(R32, RXS_FIFO, fifo);
    rmw(PROBE_BASE + 0x9c, probe_word++);
    want(R8, fifo + off, 0xa4u | owner);
}

static void owned(uint32_t fifo, uint32_t off, unsigned last, unsigned count, unsigned ord)
{
    const uint32_t a = fifo + off;
    probe(fifo, off, 1);
    want(R32, RXS_STATS, OWNED_BASE);
    rmw(OWNED_BASE + 0xa0, owned_word++);
    /* Distinct scripted samples test which read supplies each field. */
    want(R8, a, 0x21u | (last ? 2u : 0u));
    want(R8, a, 0x1du | (count << 5));
    want(R8, a, 0xe1u | (ord << 2));
}

static void budget(uint16_t value) { want(R16, RXS_BUDGET, value); }

static void miss(uint16_t value)
{
    want(DELAY, 0, 10000u);
    budget(value);
}

static void check(unsigned accepted, unsigned valid, unsigned commit)
{
    struct rxs_batch got = {UINT16_MAX, UINT16_MAX, UINT8_MAX, UINT8_MAX};
    rxs_gather(&got);
    if (pos != used)
        fail("returned before end of trace");
    if (got.head != start_head || got.accepted != accepted ||
        got.valid != valid || got.commit != commit) {
        fprintf(stderr, "batch={%u,%u,%u,%u}, want={%u,%u,%u,%u}\n",
                (unsigned)got.head, (unsigned)got.accepted, (unsigned)got.valid,
                (unsigned)got.commit, (unsigned)start_head, accepted, valid, commit);
        fail("wrong batch");
    }
}

static void prefixes(void)
{
    begin("empty head", 17, F17, 0x26);
    stat(0x98);
    check(0, 0, 0);

    begin("owned head, unowned reprobe", 127, F127, 0x27);
    probe(FIFO_PROBE, F127, 0);
    miss(0);
    stat(0xb8);
    check(0, 0, 1);

    begin("nonlast equality, zero accepted", 127, F127, 0x25);
    owned(FIFO_PROBE, F127, 0, 1, 7);
    stat(0xb4);
    check(0, 0, 1);

    begin("prefix excludes offending owned nonlast", 127, F127, 0x65);
    owned(FIFO_PROBE, F127, 0, 3, 7);
    budget(0);
    owned(FIFO_OTHER, F0, 0, 1, 0);
    stat(0xb4);
    check(1, 0, 1);
}

static void lasts(void)
{
    static const struct {
        const char *name;
        uint8_t count, ord, valid, first_stat, second_stat;
    } v[] = {
        {"valid last across 127 to 0", 2, 2, 1, 0xa4, 0},
        {"count differs from ordinal only", 2, 3, 0, 0xac, 0},
        {"count differs from seen only", 3, 3, 0, 0xb0, 0},
        {"count differs from ordinal and seen", 3, 2, 0, 0xac, 0xb0}
    };
    for (size_t i = 0; i < sizeof v / sizeof v[0]; ++i) {
        begin(v[i].name, 127, F127, 0xe5);
        owned(FIFO_PROBE, F127, 0, 7, 5);
        budget(0);
        owned(FIFO_OTHER, F0, 1, v[i].count, v[i].ord);
        stat(0xa8);
        stat(v[i].first_stat);
        if (v[i].second_stat)
            stat(v[i].second_stat);
        check(2, v[i].valid, 1);
    }
}

static void live_limits(void)
{
    for (unsigned advance = 0; advance < 2; ++advance) {
        begin(advance ? "misses span slots" : "budget drops after accepting nonlast",
              127, F127, 0x85);
        owned(FIFO_PROBE, F127, 0, 4, 1);
        budget(0);
        probe(FIFO_OTHER, F0, 0);
        miss(1); /* Limit increased during delay; equality allows a reprobe. */
        owned(FIFO_PROBE, F0, 0, 4, 7);
        budget((uint16_t)advance);
        if (advance) {
            probe(FIFO_OTHER, F1, 0);
            miss(1);
        }
        stat(0xb8);
        check(2, 0, 1);
    }
}

static void miss_width(void)
{
    for (unsigned wrap = 0; wrap < 2; ++wrap) {
        begin(wrap ? "delay and reprobe through 16-bit rollover" : "timeout at miss 256",
              127, F127, 0x45);
        owned(FIFO_PROBE, F127, 0, 2, 0);
        budget(0);
        const uint32_t n = wrap ? 65537u : 256u;
        for (uint32_t i = 1; i <= n; ++i) {
            probe(FIFO_OTHER, F0, 0);
            miss(wrap ? (i < 65536u ? UINT16_MAX : 0u) : 255u);
        }
        /* Wrap vector: budget 0 permits miss 65536 (counter 0), not 65537. */
        stat(0xb8);
        check(1, 0, 1);
    }
}

int main(void)
{
    prefixes();
    lasts();
    live_limits();
    miss_width();
    puts("gather traces OK");
    return 0;
}
