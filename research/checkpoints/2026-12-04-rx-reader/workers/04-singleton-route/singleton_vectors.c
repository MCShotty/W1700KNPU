/* Standalone host reference traces; keep this file beside singleton.c.
 *   d=$(mktemp -d)
 *   : > "$d/reader.h"
 *   cc -std=c99 -O2 -Wall -Wextra -Werror -I"$d" singleton_vectors.c -o "$d/vectors"
 *   "$d/vectors"
 *   rm -rf "$d"
 * The harness presents read values in order; it neither writes an empty
 * marker nor runs a consumer. CUT ends only the host trace at a read boundary.
 */
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* Addresses from s3; backing and source addresses are synthetic. */
enum {
    RADIO_CELL = 0x3e901f18u, WORK_CELL = 0x3e901f04u,
    RING_CELL = 0x3e901f3cu, GATE_CELL = 0x3e902a78u,
    HEAD_CELL = 0x3e9046e4u,
    RADIO_A = 0x48000000u, RADIO_B = 0x48001000u,
    WORK_A = 0x48002000u, WORK_B = 0x48003000u,
    RING_A = 0x48100000u, RING_B = 0x48108000u,
    SLOT_EARLY = 0x48100170u, SLOT_A_END = 0x48107ff0u,
    SLOT_B_END = 0x4810fff0u,
    HDR_LO = 0x44003800u, HDR_HI = 0x40000800u,
    META = 0x00b203aeu /* terminal, option bits set, length 0x75 */
};

enum op { READ8, READ16, READ32, WRITE16, WRITE32, ENQUEUE, RELEASE, CUT };
struct event { enum op op; uint32_t addr, value; };
#define R8(a, v)  {READ8, a, v}
#define R16(a, v) {READ16, a, v}
#define R32(a, v) {READ32, a, v}
#define W16(a, v) {WRITE16, a, v}
#define W32(a, v) {WRITE32, a, v}
#define RMW(a, old, new) R32(a, old), W32(a, new)
#define Q(id, len) {ENQUEUE, id, len}
#define F(id)      {RELEASE, id, 0u}

static const struct event normal[] = {
    W32(HDR_LO, META), R8(GATE_CELL, 0x80u), Q(7u, 0x75u)
};
static const struct event table_route[] = {
    W32(HDR_HI, META), R8(GATE_CELL, 0u), Q(0xffff8001u, 0x75u),
    F(0x00008001u), R32(RADIO_CELL, 0u)
};
static const struct event mark1[] = {
    R32(RADIO_CELL, RADIO_A), RMW(RADIO_A + 0x150u, UINT32_MAX, 0u),
    W32(HDR_LO, 0x10b203aeu), R8(GATE_CELL, 0u), Q(7u, 0x75u)
};
static const struct event mark2[] = {
    R32(RADIO_CELL, RADIO_A), RMW(RADIO_A + 0x150u, 19u, 20u),
    W32(HDR_HI, 0x20b203aeu), R8(GATE_CELL, 0u), Q(0xffff8001u, 0x75u),
    F(0x00008001u), R32(RADIO_CELL, RADIO_B),
    RMW(RADIO_B + 0x20u, UINT32_MAX, 0u)
};
static const struct event ready[] = {
    W32(HDR_LO, META), R8(GATE_CELL, 0u), R16(HEAD_CELL, 0x17u),
    R32(RING_CELL, RING_A), R32(SLOT_EARLY, 0xfeu),
    W32(SLOT_EARLY + 4u, 7u), W32(SLOT_EARLY + 8u, META), W32(SLOT_EARLY, 4u),
    R32(WORK_CELL, WORK_A), RMW(WORK_A + 0x134u, 23u, 24u), W16(HEAD_CELL, 0x18u)
};
static const struct event delayed[] = {
    W32(HDR_HI, META), R8(GATE_CELL, 0u), R16(HEAD_CELL, 0x7ffu),
    R32(RING_CELL, RING_A), R32(SLOT_A_END, 4u),
    R32(WORK_CELL, WORK_A), RMW(WORK_A + 0x110u, UINT32_MAX, 0u),
    R32(RING_CELL, RING_B), R32(SLOT_B_END, 4u),
    R32(WORK_CELL, WORK_B), RMW(WORK_B + 0x110u, 8u, 9u),
    R32(RING_CELL, RING_B), R32(SLOT_B_END, 0xfeu),
    W32(SLOT_B_END + 4u, 0x00008001u), W32(SLOT_B_END + 8u, META), W32(SLOT_B_END, 4u),
    R32(WORK_CELL, WORK_A), RMW(WORK_A + 0x134u, UINT32_MAX, 0u), W16(HEAD_CELL, 0u)
};
static const struct event held[] = {
    W32(HDR_LO, META), R8(GATE_CELL, 0u), R16(HEAD_CELL, 0u),
    R32(RING_CELL, RING_A), R32(RING_A, 4u),
    R32(WORK_CELL, WORK_A), RMW(WORK_A + 0x110u, 0u, 1u),
    R32(RING_CELL, RING_A), R32(RING_A, 4u),
    R32(WORK_CELL, WORK_A), RMW(WORK_A + 0x110u, 1u, 2u),
    R32(RING_CELL, RING_A), {CUT, RING_A, 0u}
};

struct vector {
    const char *name;
    uint32_t indication;
    uint16_t id;
    uint32_t header, enqueue_result;
    const struct event *events;
    size_t count;
};
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define TRACE(a) a, COUNT(a)
static const struct vector vectors[] = {
    {"normal: gate set", 0x04150005u, 7u, HDR_LO, 0u, TRACE(normal)},
    {"0x400: gate clear, null failure stats", 0x04150400u, 0x8001u, HDR_HI, 1u, TRACE(table_route)},
    {"mark 1: gate clear", 0x14150401u, 7u, HDR_LO, 0u, TRACE(mark1)},
    {"mark 2: gate clear, enqueue fails", 0x241503ffu, 0x8001u, HDR_HI, 0x80000000u, TRACE(mark2)},
    {"0x3ff: empty at first poll", 0x041503ffu, 7u, HDR_LO, 0u, TRACE(ready)},
    {"unmarked nibble 3, 0x401: busy, rebase, busy, empty", 0x34150401u, 0x8001u, HDR_HI, 0u, TRACE(delayed)},
    {"held busy: no publication in prefix", 0x04150005u, 7u, HDR_LO, 0u, TRACE(held)}
};

static const struct vector *active;
static size_t pos;
static jmp_buf cutoff;

static void check(int ok, const char *why)
{
    if (!ok) {
        fprintf(stderr, "%s: trace position %zu: %s\n", active->name, pos, why);
        exit(EXIT_FAILURE);
    }
}
#define CHECK(expr) check((expr), #expr)

static uint32_t event(enum op op, uint32_t addr)
{
    CHECK(pos < active->count);
    const struct event *e = &active->events[pos];
    CHECK(e->addr == addr);
    if (e->op == CUT) {
        CHECK(op == READ32);
        ++pos;
        longjmp(cutoff, 1);
    }
    CHECK(e->op == op);
    ++pos;
    return e->value;
}

/* Test-only implementations of the reader.h slice used by singleton.c. */
#define W1700K_RX_READER_H
static inline uint8_t rxr_u8(uint32_t a) { return (uint8_t)event(READ8, a); }
static inline uint16_t rxr_u16(uint32_t a) { return (uint16_t)event(READ16, a); }
static inline uint32_t rxr_u32(uint32_t a) { return event(READ32, a); }
static inline void rxr_s16(uint32_t a, uint16_t v) { CHECK(event(WRITE16, a) == v); }
static inline void rxr_s32(uint32_t a, uint32_t v) { CHECK(event(WRITE32, a) == v); }
static inline void rxr_inc(uint32_t a) { rxr_s32(a, rxr_u32(a) + 1u); }

uint32_t rxr_enqueue(uint32_t id, uint32_t total, uint32_t flow, uint32_t reason,
                     uint32_t group, uint32_t flags, uint32_t length)
{
    const uint32_t expected = event(ENQUEUE, id);
    CHECK(total == expected && length == expected);
    CHECK(flow == 0u && reason == 0u && group == 1u && flags == 2u);
    return active->enqueue_result;
}
void rxr_release(uint32_t id) { (void)event(RELEASE, id); }

#include "singleton.c"

static void run(const struct vector *v)
{
    active = v;
    pos = 0;
    if (setjmp(cutoff) == 0) {
        rxr_singleton(v->indication, v->id, META, v->header);
        CHECK(v->events[v->count - 1u].op != CUT);
    }
    CHECK(pos == v->count);
}

int main(void)
{
    for (size_t i = 0; i < COUNT(vectors); ++i)
        run(&vectors[i]);
    puts("singleton reference vectors passed");
    return 0;
}
