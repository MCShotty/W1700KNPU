/* Selected TX7 hosted transaction oracle; see primary_sampling_transitions.md.
 * cc -std=c11 -O2 -Wall -Wextra -Werror -DRXP_TEST -DRXP_TEST_DEFER \
 *    -I. primary.c test_primary_sampling.c -o test_primary_sampling
 * ./test_primary_sampling
 * Link primary.c separately. Only the public ABI comes from primary.h.
 */
#include <inttypes.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#if !defined(RXP_TEST) || !defined(RXP_TEST_DEFER)
#error "Compile both translation units with -DRXP_TEST -DRXP_TEST_DEFER"
#endif
#include "primary.h"

enum op { R8, R16, R32, W8, W16, W32, PUB, FREE, DEFER0 };
enum ending { NORMAL_RETURN, CUT_AT_PUBLISH };
enum { PUB_ARGS = 9, TRACE_CAP = 1 + 256 * 28 + 2 };

static const char *const op_name[] = {"R8", "R16", "R32", "W8", "W16", "W32",
                                      "publish", "free", "selected defer0"};
static struct event {
    enum op op;
    uint32_t addr, value;
    uint32_t args[PUB_ARGS];
    enum ending end;  /* PUB only */
} trace[TRACE_CAP];
static size_t pos, used;
static uint32_t lane;
static const char *trial = "fixture setup";
static jmp_buf publish_cut;

static _Noreturn void fail(const char *why)
{
    fprintf(stderr, "%s (lane %" PRIu32 "), event %zu/%zu: %s\n",
            trial, lane, pos, used, why);
    exit(EXIT_FAILURE);
}

static struct event *want(enum op op, uint32_t addr, uint32_t value)
{
    if (used == TRACE_CAP)
        fail("fixture exceeds event capacity");
    struct event *e = &trace[used++];
    *e = (struct event){.op = op, .addr = addr, .value = value};
    return e;
}

static const struct event *match(enum op op, uint32_t addr, uint32_t value)
{
    if (pos == used) {
        fprintf(stderr, "extra %s (addr=%08" PRIx32 ", value=%08" PRIx32 ")\n",
                op_name[op], addr, value);
        fail("unexpected transaction after the scripted end");
    }
    const struct event *e = &trace[pos];
    const int has_input = op == W8 || op == W16 || op == W32 || op == FREE;
    if (e->op != op || e->addr != addr || (has_input && e->value != value)) {
        fprintf(stderr, "want %s (addr=%08" PRIx32 ", sample/value=%08" PRIx32
                        "), got %s (addr=%08" PRIx32 ", input=%08" PRIx32 ")\n",
                op_name[e->op], e->addr, e->value, op_name[op], addr, value);
        fail("wrong transaction kind, width, address, or input value");
    }
    return e;
}

static uint32_t tap(enum op op, uint32_t addr, uint32_t value)
{
    const uint32_t sample = match(op, addr, value)->value;
    ++pos;
    return sample;
}

uint8_t rxp_u8(uint32_t a) { return (uint8_t)tap(R8, a, 0); }
uint16_t rxp_u16(uint32_t a) { return (uint16_t)tap(R16, a, 0); }
uint32_t rxp_u32(uint32_t a) { return tap(R32, a, 0); }
void rxp_w8(uint32_t a, uint8_t v) { (void)tap(W8, a, v); }
void rxp_w16(uint32_t a, uint16_t v) { (void)tap(W16, a, v); }
void rxp_w32(uint32_t a, uint32_t v) { (void)tap(W32, a, v); }
void rxp_free(uint32_t id) { (void)tap(FREE, 0, id); }

/* Return to C so that any access after the defer hook is also checked. */
void rxp_selected_defer0(void) { (void)tap(DEFER0, 0, 0); }

uint32_t rxp_publish(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3,
                     uint32_t a4, uint32_t a5, uint32_t a6, uint32_t a7,
                     uint32_t ninth)
{
    const struct event *e = match(PUB, 0, 0);
    const uint32_t got[PUB_ARGS] = {a0, a1, a2, a3, a4, a5, a6, a7, ninth};
    for (size_t i = 0; i < PUB_ARGS; ++i) {
        if (got[i] != e->args[i]) {
            fprintf(stderr, "publish arg %zu: want %08" PRIx32 ", got %08" PRIx32 "\n",
                    i + 1u, e->args[i], got[i]);
            fail("wrong scheduler argument");
        }
    }
    ++pos;
    if (e->end == CUT_AT_PUBLISH)
        longjmp(publish_cut, 1);  /* caller does not observe a return value */
    return e->value;
}

/* RV32 PC-relative cells from s8; banks are just synthetic address tokens. */
static const struct lane_map {
    uint32_t cursor, fifo, stats, fifo_bank, stats_bank;
} map[2] = {
    {0x3e902cecu, 0x3e902aa8u, 0x3e901f04u, 0x51000000u, 0x53000000u},
    {0x3e902aacu, 0x3e901f48u, 0x3e901f18u, 0x52000000u, 0x54000000u}
};

static void begin(const char *name, uint32_t l, uint16_t h)
{
    trial = name;
    lane = l;
    if (l >= 2 || h >= 512)
        fail("fixture lane or initial cursor out of domain");
    pos = used = 0;
    want(R16, map[lane].cursor, h);
}

static void run(enum ending expected)
{
    if (setjmp(publish_cut) == 0) {
        rxp_consume(lane);
        if (expected != NORMAL_RETURN)
            fail("consumer returned rather than cutting at publish");
    } else if (expected != CUT_AT_PUBLISH) {
        fail("unexpected cut at publish");
    }
    if (pos != used) {
        const struct event *e = &trace[pos];
        fprintf(stderr, "next required %s (addr=%08" PRIx32 ")\n", op_name[e->op], e->addr);
        fail("terminated before consuming the full trace");
    }
}

/* Entire traces are built before calling the consumer. In particular, a new
 * base is delivered only at its prescribed read; no fallback memory exists.
 * n is the zero-based probe ordinal within one call, not the ring cursor.
 */
static uint32_t probe(unsigned n, uint16_t h, uint8_t flags)
{
    const uint32_t base = map[lane].fifo_bank + 0x2000u * (uint32_t)n;
    const uint32_t d = base + 12u * (uint32_t)h;
    want(R32, map[lane].fifo, base);
    want(R8, d + 10u, flags);
    return d;
}

enum stat_sample { SEEN, OUTCOME, DONE };

static uint32_t stat_address(unsigned n, enum stat_sample phase, uint32_t off)
{
    const uint32_t base = map[lane].stats_bank + 0x100u * (3u * n + (unsigned)phase);
    want(R32, map[lane].stats, base);
    return base + off;
}

static void inc32(uint32_t addr, uint32_t before)
{
    want(R32, addr, before);
    want(W32, addr, before + 1u);
}

static void owned(unsigned n, uint32_t d, uint32_t id)
{
    const uint32_t counter = stat_address(n, SEEN, 0x24u);
    want(R32, d, id);
    inc32(counter, UINT32_MAX);
}

/* The scenario supplies the exact next cursor, not a copy of the native
 * cursor/budget control flow. No re-probe or access is implied by this tail.
 */
static void retire(unsigned n, uint32_t d, uint16_t next)
{
    want(W32, d, UINT32_MAX);
    want(W32, d + 4u, 0);
    want(W16, d + 8u, 0);
    want(W8, d + 11u, 0);
    want(W8, d + 10u, 0);
    const uint32_t counter = stat_address(n, DONE, 0x14u);
    want(W16, map[lane].cursor, next);
    inc32(counter, 0x1234ffffu);
}

static void negative_slot(unsigned n, uint16_t h, uint16_t next, uint32_t id)
{
    const uint32_t d = probe(n, h, 0x81u);
    owned(n, d, id);
    inc32(stat_address(n, OUTCOME, 0x28u), 0x7fffffffu);
    retire(n, d, next);
}

static void zero_slot(unsigned n, uint16_t h, uint16_t next)
{
    const uint32_t d = probe(n, h, 0x43u);
    owned(n, d, 0);
    want(R16, d + 6u, 0);
    inc32(stat_address(n, OUTCOME, 0x2cu), 0x7fffffffu);
    retire(n, d, next);
}

static const struct publish_vector {
    uint32_t id, packet_base, tag_address;
    uint8_t own_flags, publish_flags;
    uint16_t free_sample;
    uint32_t args[PUB_ARGS];  /* literal expected words; arg index 2 is the lane */
} v_ok = {
    .id = 3u, .packet_base = 0xbffff000u, .tag_address = 0x80000800u,
    .own_flags = 0x25u, .publish_flags = 0xd6u, .free_sample = 0x8a5du,
    .args = {0x80000880u, 0x8001u, 0, 0x91a2u, 0xb7u, 0x35u, 0xe4c5u, 1u,
             0xa89bcdefu}
}, v_busy = {
    .id = 0, .packet_base = 0xd2345000u, .tag_address = 0x52345000u,
    .own_flags = 0xebu, .publish_flags = 0xc4u, .free_sample = 0xf123u,
    .args = {0x92345080u, 0x0123u, 0, 0x0246u, 0x9du, 0x31u, 0xfe19u, 0,
             0x10293847u}
};

static uint32_t offer(unsigned n, uint16_t h, const struct publish_vector *v,
                      uint32_t result, enum ending end)
{
    const uint32_t d = probe(n, h, v->own_flags);
    owned(n, d, v->id);
    want(R16, d + 6u, v->args[1]);
    want(R32, 0x3e90396cu, v->packet_base);
    want(R8, d + 10u, v->publish_flags); /* one new sample supplies BOTH flag args */
    want(R32, v->tag_address, v->args[8]);
    want(R16, d + 8u, v->args[6]);
    want(R8, d + 11u, v->args[4]);
    want(R16, d + 4u, v->args[3]);
    struct event *e = want(PUB, 0, result);
    for (size_t i = 0; i < PUB_ARGS; ++i)
        e->args[i] = v->args[i];
    e->args[2] = lane;
    e->end = end;
    return d;
}

static void release_and_retire(unsigned n, uint32_t d, uint16_t next,
                               uint32_t outcome_off, uint16_t free_sample)
{
    const uint32_t counter = stat_address(n, OUTCOME, outcome_off);
    const uint32_t before = 0x89abffffu;
    want(R32, counter, before);
    want(R16, d, free_sample); /* after count read, before count write */
    want(W32, counter, before + 1u);
    want(FREE, 0, free_sample); /* lhu: pass the changed ID, zero-extended */
    retire(n, d, next);
}

static void accepted_slot(unsigned n, uint16_t h, uint16_t next,
                          const struct publish_vector *v)
{
    const uint32_t d = offer(n, h, v, 0, NORMAL_RETURN);
    release_and_retire(n, d, next, 0x30u, v->free_sample);
}

static void refused_lane1(uint16_t h, uint16_t next, uint32_t result)
{
    if (lane != 1 || result == 0)
        fail("fixture needs lane 1 and a returned failure");
    const uint32_t d = offer(0, h, &v_busy, result, NORMAL_RETURN);
    release_and_retire(0, d, next, 0x6cu, v_busy.free_sample);
}

/* Terminal on purpose: no stats reload, ID re-read, free, clear, head store,
 * +0x14 or next probe is allowed for this offered record after PUB returns.
 */
static void deferred_lane0(unsigned n, uint16_t h, uint32_t result)
{
    if (lane != 0 || result == 0)
        fail("fixture needs lane 0 and a returned failure");
    (void)offer(n, h, &v_busy, result, NORMAL_RETURN);
    want(DEFER0, 0, 0);
}

static void unowned_and_drops(void)
{
    for (uint32_t l = 0; l < 2u; ++l) {
        begin("initial unowned", l, 17);
        (void)probe(0, 17, 0xa6u);
        run(NORMAL_RETURN);
    }

    begin("negative at 511, zero at 0, then unowned", 0, 511);
    negative_slot(0, 511, 0, 0x80000003u);
    zero_slot(1, 0, 1);
    (void)probe(2, 1, 0xe4u);
    run(NORMAL_RETURN);

    begin("one negative slot at 511", 1, 511);
    negative_slot(0, 511, 0, 0x80000003u);
    run(NORMAL_RETURN);

    begin("one zero-length slot", 1, 17);
    zero_slot(0, 17, 18);
    run(NORMAL_RETURN);
}

static void lane_one_returns(void)
{
    begin("lane 1 accepts and retires one slot at 511", 1, 511);
    accepted_slot(0, 511, 0, &v_ok);
    run(NORMAL_RETURN);

    begin("lane 1 refusal still releases and wraps at 511", 1, 511);
    refused_lane1(511, 0, UINT32_MAX);
    run(NORMAL_RETURN);

    begin("lane 1 upper-half-only failure still releases", 1, 73);
    refused_lane1(73, 74, 0x00010000u);
    run(NORMAL_RETURN);
}

static void lane_zero_retention(void)
{
    begin("lane 0 refusal retains initial head at 511", 0, 511);
    deferred_lane0(0, 511, UINT32_MAX);
    run(NORMAL_RETURN);

    /* Independent scripted retry: same head, address and offer, now accepted. */
    begin("lane 0 retained head is accepted on scripted retry", 0, 511);
    accepted_slot(0, 511, 0, &v_busy);
    (void)probe(1, 0, 0xe4u);
    run(NORMAL_RETURN);

    begin("lane 0 accepts at 510 then retains refused sibling at 511", 0, 510);
    accepted_slot(0, 510, 511, &v_ok);
    deferred_lane0(1, 511, 0x00010000u);
    run(NORMAL_RETURN);
}

static void publish_cuts(void)
{
    for (uint32_t l = 0; l < 2u; ++l) {
        begin("cut at scheduler entry (no returned status)", l, 511);
        (void)offer(0, 511, &v_busy, UINT32_MAX, CUT_AT_PUBLISH);
        run(CUT_AT_PUBLISH);
    }
}

static void lane_zero_budget(void)
{
    begin("lane 0 budget: exactly 256 retirements, no further probe", 0, 511);
    /* Probe indices: 511, 0 ... 254. Required cursor stores: 0 ... 255. */
    for (uint16_t n = 0; n < 256u; ++n)
        negative_slot(n, n == 0 ? 511u : (uint16_t)(n - 1u), n, UINT32_MAX);
    run(NORMAL_RETURN);
}

int main(void)
{
    unowned_and_drops();
    lane_one_returns();
    lane_zero_retention();
    publish_cuts();
    lane_zero_budget();
    puts("primary sampling traces OK");
    return EXIT_SUCCESS;
}
