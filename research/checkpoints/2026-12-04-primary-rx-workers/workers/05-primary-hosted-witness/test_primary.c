/* Hosted source oracle from the RV32 listing at 0x8400a3f6 and the selected
 * TX7 refusal detour at 0x8400a5b6 (SELECTED_RETURN.md). No firmware is run.
 * From this directory, point PRIMARY_DIR at the candidate primary.c/primary.h:
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -DRXP_TEST -I"$PRIMARY_DIR" \
 *      "$PRIMARY_DIR/primary.c" primary_test_trace.c test_primary.c -o test_primary
 *   ./test_primary
 * Optionally add -DRXP_TEST_DEFER to all three TUs to also check the control-only
 * helper call. The ownership assertions run with or without that marker.
 */
#ifndef RXP_TEST
#error Build the candidate and these tests with -DRXP_TEST
#endif
#include "primary.h"
#include "primary_test_trace.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IO(k,n,a,v) ((struct pt_event){.kind=(k), .bytes=(n), .address=(a), .value=(v)})
#define R(n,a,v) pt_add(IO('R', n, a, v))
#define W(n,a,v) pt_add(IO('W', n, a, v))
#define POOL     UINT32_C(0x3e90396c)
#define CONTROL  UINT32_C(0x3e901f04)
#define NO_MAP   UINT32_C(0x70000000)
#define TOTAL0   UINT32_MAX
#define BAD0     UINT32_C(0x10203040)
#define ZERO0    UINT32_MAX
#define DONE0    UINT32_MAX
#define OK0      UINT32_C(0x13579bdf)
#define FAIL0    UINT32_C(0xf0123456)

enum { RING_LEN = 512, SLOT_BYTES = 12, OTHER_CURSOR = 113, CURSOR_GUARD = 0x6d5a };
struct lane_regs { uint32_t ring_cell, stat_cell, cursor, ring, stat; };
/* First three columns are AUIPC-relative cells; last two are fixture bases. */
static const struct lane_regs regs[2] = {
    {0x3e902aa8, 0x3e901f04, 0x3e902cec, 0x10000000, 0x10004000},
    {0x3e901f48, 0x3e901f18, 0x3e902aac, 0x10002000, 0x10005000}
};
static uint8_t control[0x1a70], ring[2][RING_LEN * SLOT_BYTES], stat[2][0x300], meta[2][4];

struct slot_data { uint32_t id; uint16_t half4, length, half8; uint8_t flags, byte11; };
static const struct slot_data owned = {0x01020304, 0x8dea, 0xfff1, 0xa1b2, 0xff, 0xc7};

static void setup(const char *label, uint32_t lane, unsigned start)
{
    pt_begin(label, lane);
    memset(control, 0, sizeof(control));
    memset(ring, 0, sizeof(ring));
    memset(stat, 0, sizeof(stat));
    pt_map(CONTROL, control, sizeof(control));
    for (unsigned i = 0; i < 2; ++i) {
        const struct lane_regs *q = &regs[i];
        pt_map(q->ring, ring[i], sizeof(ring[i]));
        pt_map(q->stat, stat[i], sizeof(stat[i]));
        pt_put(4, q->ring_cell, q->ring);
        pt_put(4, q->stat_cell, q->stat);
        pt_put(2, q->cursor, i == lane ? start : OTHER_CURSOR);
        pt_put(2, q->cursor + 2, CURSOR_GUARD);
        pt_put(4, q->stat + 0x14, DONE0);
        pt_put(4, q->stat + 0x24, TOTAL0);
        pt_put(4, q->stat + 0x28, BAD0);
        pt_put(4, q->stat + 0x2c, ZERO0);
        pt_put(4, q->stat + 0x30, OK0);
        pt_put(4, q->stat + 0x6c, FAIL0);
    }
}

static uint32_t slot(const struct lane_regs *q, unsigned index)
{
    return q->ring + index * SLOT_BYTES;
}

static void plant(uint32_t a, struct slot_data s)
{
    pt_put(4, a, s.id);
    pt_put(2, a + 4, s.half4);
    pt_put(2, a + 6, s.length);
    pt_put(2, a + 8, s.half8);
    pt_put(1, a + 10, s.flags);
    pt_put(1, a + 11, s.byte11);
}

static void slot_is(uint32_t a, struct slot_data s)
{
    pt_eq(4, a, s.id, "slot ID word");
    pt_eq(2, a + 4, s.half4, "slot half +4");
    pt_eq(2, a + 6, s.length, "slot length");
    pt_eq(2, a + 8, s.half8, "slot half +8");
    pt_eq(1, a + 10, s.flags, "slot ownership/flags");
    pt_eq(1, a + 11, s.byte11, "slot final byte");
}

static void cleared(uint32_t a)
{
    slot_is(a, (struct slot_data){.id=UINT32_MAX});
}

static void counts(const struct lane_regs *q, uint32_t total, uint32_t bad,
                   uint32_t zero, uint32_t done, uint32_t ok, uint32_t fail)
{
    pt_eq(4, q->stat + 0x14, DONE0 + done, "retirement count");
    pt_eq(4, q->stat + 0x24, TOTAL0 + total, "owned-slot count");
    pt_eq(4, q->stat + 0x28, BAD0 + bad, "negative ID count");
    pt_eq(4, q->stat + 0x2c, ZERO0 + zero, "zero-length count");
    pt_eq(4, q->stat + 0x30, OK0 + ok, "consumer publish-success count");
    pt_eq(4, q->stat + 0x6c, FAIL0 + fail, "consumer publish-failure count");
}

static void cursors(uint32_t lane, unsigned expected)
{
    pt_eq(2, regs[lane].cursor, expected, "consumed-lane cursor");
    pt_eq(2, regs[lane ^ 1u].cursor, OTHER_CURSOR, "other-lane cursor");
    for (unsigned i = 0; i < 2; ++i)
        pt_eq(2, regs[i].cursor + 2, CURSOR_GUARD, "cursor's adjacent halfword");
    counts(&regs[lane ^ 1u], 0, 0, 0, 0, 0, 0);
}

static void must_finish(enum pt_status want)
{
    struct pt_report got = pt_run(rxp_consume);
    if (got.status != want || got.seen != got.length) {
        pt_show(&got);
        pt_require(0, want == PT_PARKED ? "expected scheduler boundary" : "expected normal return");
    }
}

static void probe(const struct lane_regs *q, uint32_t a, uint8_t flags)
{
    R(4, q->ring_cell, q->ring);
    R(1, a + 10, flags);
}

static void increment(uint32_t a, uint32_t old)
{
    R(4, a, old);
    W(4, a, old + 1u);
}

/* a45a..a480 and a592..a5a6: the owned count precedes dispatch. */
static void prefix(const struct lane_regs *q, uint32_t a, struct slot_data s, uint32_t total)
{
    probe(q, a, s.flags);
    R(4, q->stat_cell, q->stat);
    R(4, a, s.id);
    increment(q->stat + 0x24, total);
}

/* a490..a4ce / a518..a526: flags are the last descriptor write. */
static void retire(const struct lane_regs *q, uint32_t a, unsigned next,
                   uint32_t dest, uint32_t done)
{
    W(4, a, UINT32_MAX);
    W(4, a + 4, 0);
    W(2, a + 8, 0);
    W(1, a + 11, 0);
    W(1, a + 10, 0);
    R(4, q->stat_cell, dest);
    W(2, q->cursor, next);
    increment(dest + 0x14, done);
}

static void unowned_at_entry(uint32_t lane)
{
    const struct lane_regs *q = &regs[lane];
    const uint32_t a = slot(q, 511);
    struct slot_data unowned = owned;
    unowned.flags = 0xfe; /* Nonzero flags, but bit 0 clear. */
    setup("unowned at entry", lane, 511);
    plant(a, unowned);
    plant(slot(q, 0), owned); /* May not skip over the unowned slot. */
    R(2, q->cursor, 511);
    probe(q, a, 0xfe);
    must_finish(PT_RETURNED); /* No stats access, helper, slot clear, or cursor write. */
    slot_is(a, unowned);
    slot_is(slot(q, 0), owned);
    cursors(lane, 511);
    counts(q, 0, 0, 0, 0, 0, 0);
}

static void zero_length(uint32_t lane)
{
    const struct lane_regs *q = &regs[lane];
    const uint32_t a = slot(q, 41), next = slot(q, 42);
    struct slot_data zero = owned, following = owned;
    zero.length = 0;
    following.flags = lane ? 0xff : 0x80;
    setup("owned zero length", lane, 41);
    plant(a, zero);
    plant(next, following);
    R(2, q->cursor, 41);
    prefix(q, a, zero, TOTAL0);
    R(2, a + 6, 0);
    R(4, q->stat_cell, q->stat);
    increment(q->stat + 0x2c, ZERO0);
    retire(q, a, 42, q->stat, DONE0);
    if (lane == 0)
        probe(q, next, 0x80); /* Early unowned stop after making progress. */
    must_finish(PT_RETURNED); /* No scheduler or free, even with nonnegative ID. */
    cleared(a);
    slot_is(next, following);
    cursors(lane, 42);
    counts(q, 1, 0, 1, 1, 0, 0);
}

static void quota(uint32_t lane, unsigned budget)
{
    const struct lane_regs *q = &regs[lane];
    setup(lane ? "one-slot quota" : "256-slot quota", lane, 511);
    R(2, q->cursor, 511);
    for (unsigned i = 0; i < budget; ++i) {
        uint32_t a = slot(q, i ? i - 1 : 511);
        struct slot_data bad = owned;
        bad.id = UINT32_C(0x80000023) + i; /* Signed negative, not just -1. */
        plant(a, bad);
        prefix(q, a, bad, TOTAL0 + i);
        R(4, q->stat_cell, q->stat);       /* No length fetch on this branch. */
        increment(q->stat + 0x28, BAD0 + i);
        retire(q, a, i, q->stat, DONE0 + i);
    }
    uint32_t beyond = slot(q, budget - 1);
    plant(beyond, owned); /* A probe past quota is an error, not a normal unowned stop. */
    must_finish(PT_RETURNED);
    for (unsigned i = 0; i < budget; ++i)
        cleared(slot(q, i ? i - 1 : 511));
    slot_is(beyond, owned);
    cursors(lane, budget - 1);
    counts(q, budget, budget, 0, budget, 0, 0);
}

struct handoff {
    const char *label;
    struct slot_data before;
    uint8_t resampled_flags;
    uint32_t flag6, flag1;
    uint32_t pool, metadata_addr, metadata, payload;
    uint32_t reply, outcome_offset, replacement, freed_id;
};
/* Literal address/argument witnesses for a528..a570. In the first case the
 * full ID's byte displacement 0x08001800 carries across the metadata alias
 * boundary; the payload, unlike metadata, masks AFTER adding the displacement. */
static const struct handoff success = {
    "scheduler returned zero", {0x00010003, 0xbead, 0x8123, 0xfabc, 0x01, 0xe3},
    0xd7, 0x35, 1, 0xbfffe000, 0x87fff800, 0xfedcba98, 0x87fff880,
    0, 0x30, 0xdecaf2a5, 0xf2a5
};
static const struct handoff failure = {
    "scheduler returned nonzero: dispose", {0x00020007, 0x9123, 0x8001, 0xdead, 0x03, 0xfe},
    0xa5, 0x29, 0, 0xe1400000, 0x71403800, 0x80000100, 0xb1403880,
    0x80000000, 0x6c, 0xabcd8b02, 0x8b02
};

static void map_metadata(const struct handoff *h, uint8_t *backing)
{
    pt_map(h->metadata_addr, backing, sizeof(meta[0]));
    pt_put(4, h->metadata_addr, h->metadata);
}

static void publish_reads(uint32_t a, const struct handoff *h)
{
    R(2, a + 6, h->before.length);
    R(4, POOL, h->pool);
    if (h->before.flags != h->resampled_flags)
        pt_after(1, a + 10, h->resampled_flags); /* Distinguish the two flag samples. */
    R(1, a + 10, h->resampled_flags);
    R(4, h->metadata_addr, h->metadata);
    R(2, a + 8, h->before.half8);
    R(1, a + 11, h->before.byte11);
    R(2, a + 4, h->before.half4);
}

static void expect_publish(uint32_t lane, const struct handoff *h, uint32_t reply, unsigned park)
{
    pt_add((struct pt_event){.kind='P', .address=PT_PUBLISH_PC, .value=reply, .park=park,
                             .args={h->payload, h->before.length, lane, h->before.half4,
                                    h->before.byte11, h->flag6, h->before.half8,
                                    h->flag1, h->metadata}});
}

static void expect_defer0(void)
{
#ifdef RXP_TEST_DEFER
    pt_add(IO('D', 0, PT_DEFER_SITE, 0));
#endif
}

/* a582..a58c: load the counter, reload ID with LHU, increment, then free. */
static void account_and_free(const struct lane_regs *q, uint32_t a, uint32_t stats,
                             uint32_t offset, uint32_t old, uint32_t id)
{
    R(4, q->stat_cell, stats);
    R(4, stats + offset, old);
    R(2, a, id);
    W(4, stats + offset, old + 1u);
    pt_add(IO('F', 0, PT_FREE_PC, id));
}

static void handoff_case(uint32_t lane, const struct handoff *witness, unsigned park)
{
    const struct lane_regs *q = &regs[lane];
    const uint32_t a = slot(q, 126), next = slot(q, 127);
    const uint32_t outcome = q->stat + 0x100, done = q->stat + 0x200;
    struct handoff h = *witness;
    const int retain = !park && lane == 0 && h.reply != 0;
    const int release = !park && !retain;
    const uint32_t ok_seed = h.outcome_offset == 0x30 ? UINT32_MAX : OK0;
    const uint32_t fail_seed = h.outcome_offset == 0x6c ? UINT32_MAX : FAIL0;
    struct slot_data following = owned;
    if (release && lane == 0)
        following.flags = 0x80;
    if (retain)
        h.before.flags = h.resampled_flags; /* No fixture write to the refused head. */
    setup(park ? "scheduler did not return" :
          retain ? "scheduler returned nonzero: retain lane-0 head" : h.label, lane, 126);
    plant(a, h.before);
    plant(next, following);
    map_metadata(&h, meta[0]);
    pt_put(4, POOL, h.pool);
    pt_put(4, outcome + 0x30, ok_seed);
    pt_put(4, outcome + 0x6c, fail_seed);
    pt_put(4, done + 0x14, DONE0);

    R(2, q->cursor, 126);
    prefix(q, a, h.before, TOTAL0);
    publish_reads(a, &h);
    if (release)
        pt_after(4, q->stat_cell, outcome); /* Catch using the initial stats pointer. */
    expect_publish(lane, &h, h.reply, park);
    if (retain) {
        /* Selected a5b6 -> 840528bc -> a4fa: no post-status stats load,
         * source return, descriptor cleanup, cursor write, or next probe. */
        expect_defer0();
    } else if (release) {
        /* Lane 1 still goes through a5e4 (+6c) on returned refusal.
         * Patch ID in the scheduler callback to prove the later LHU reload. */
        pt_after(4, a, h.replacement);
        account_and_free(q, a, outcome, h.outcome_offset, UINT32_MAX, h.freed_id);
        pt_after(4, q->stat_cell, done);
        retire(q, a, 127, done, DONE0);
        if (lane == 0)
            probe(q, next, 0x80);
    }

    must_finish(park ? PT_PARKED : PT_RETURNED);
    if (park) {
        struct slot_data held = h.before;
        held.flags = h.resampled_flags; /* A fixture change, not a candidate write. */
        slot_is(a, held);
    } else if (retain) {
        slot_is(a, h.before); /* All 12 bytes equal the descriptor planted before entry. */
    } else {
        cleared(a);
    }
    slot_is(next, following);
    cursors(lane, release ? 127 : 126);
    counts(q, 1, 0, 0, 0, 0, 0);
    pt_eq(4, q->stat_cell, release ? done : q->stat, "stats cell after fixture changes");
    pt_eq(4, outcome + 0x30, release && h.outcome_offset == 0x30 ? 0 : ok_seed,
          "consumer publish-success counter at reloaded stats base");
    pt_eq(4, outcome + 0x6c, release && h.outcome_offset == 0x6c ? 0 : fail_seed,
          "consumer publish-failure counter at reloaded stats base");
    pt_eq(4, done + 0x14, release ? 0 : DONE0, "retirement counter after scheduler");
}

static void prefix_success_then_retry(void)
{
    const struct lane_regs *q = &regs[0];
    const uint32_t first = slot(q, 511), head = slot(q, 0), next = slot(q, 1);
    struct handoff first_pub = success, head_pub = failure;
    struct slot_data following = owned;
    first_pub.before.flags = first_pub.resampled_flags;
    head_pub.before.flags = head_pub.resampled_flags;
    following.flags = 0x80;
    /* Both records use the same pool. The sibling's 0x10003800 displacement
     * added to the 0x7fffe000 metadata alias gives 0x90001800. */
    head_pub.pool = first_pub.pool;
    head_pub.metadata_addr = 0x90001800;
    head_pub.payload = 0x90001880;
    setup("lane 0: retire prefix, retain wrapped sibling on returned refusal", 0, 511);
    plant(first, first_pub.before);
    plant(head, head_pub.before);
    plant(next, following);
    map_metadata(&first_pub, meta[0]);
    map_metadata(&head_pub, meta[1]);
    pt_put(4, POOL, first_pub.pool);

    R(2, q->cursor, 511);
    prefix(q, first, first_pub.before, TOTAL0);
    publish_reads(first, &first_pub);
    expect_publish(0, &first_pub, 0, 0);
    account_and_free(q, first, q->stat, 0x30, OK0, 0x0003);
    retire(q, first, 0, q->stat, DONE0);
    prefix(q, head, head_pub.before, TOTAL0 + 1u);
    publish_reads(head, &head_pub);
    expect_publish(0, &head_pub, head_pub.reply, 0);
    expect_defer0();
    must_finish(PT_RETURNED); /* Exactly one free so far; no cleanup for head. */
    cleared(first);
    slot_is(head, head_pub.before);
    slot_is(next, following);
    cursors(0, 0);
    counts(q, 2, 0, 0, 1, 1, 0); /* +24 for both attempts; +30/+14 for prefix only. */

    /* Keep all backing bytes as left by the first call. Only the scripted
     * publisher reply for the retained descriptor changes, from refusal to zero. */
    pt_rearm("lane 0: retry unchanged head once after publisher becomes available");
    R(2, q->cursor, 0);
    prefix(q, head, head_pub.before, TOTAL0 + 2u);
    publish_reads(head, &head_pub);
    expect_publish(0, &head_pub, 0, 0);
    account_and_free(q, head, q->stat, 0x30, OK0 + 1u, 0x0007);
    retire(q, head, 1, q->stat, DONE0 + 1u);
    probe(q, next, following.flags);
    must_finish(PT_RETURNED);
    cleared(first);
    cleared(head);
    slot_is(next, following);
    cursors(0, 1);
    counts(q, 3, 0, 0, 2, 2, 0);
}

/* Negative controls exercise the harness, not the candidate or any device. */
static void wide_cursor(uint32_t lane) { (void)rxp_u32(regs[lane].cursor); }
static void early_release(uint32_t lane) { rxp_w8(slot(&regs[lane], 511) + 10, 0); }
static void bad_wrap(uint32_t lane) { rxp_w16(regs[lane].cursor, 512); }
static void unmapped(uint32_t lane) { (void)lane; (void)rxp_u8(NO_MAP); }
static void extra_probe(uint32_t lane)
{
    (void)rxp_u16(regs[lane].cursor);
    (void)rxp_u32(regs[lane].ring_cell);
}
static void skip_access(uint32_t lane) { (void)lane; }
static void premature_free(uint32_t lane)
{
    (void)rxp_publish(failure.payload, failure.before.length, lane, failure.before.half4,
                      failure.before.byte11, failure.flag6, failure.before.half8,
                      failure.flag1, failure.metadata);
    rxp_free(0x0007);
}

static int same_io(struct pt_event a, struct pt_event b)
{
    return a.kind == b.kind && a.bytes == b.bytes && a.address == b.address && a.value == b.value;
}

static void denied(void (*entry)(uint32_t), enum pt_status status, size_t at,
                   struct pt_event expected, struct pt_event actual)
{
    struct pt_report got = pt_run(entry);
    if (got.status != status || got.at != at || got.seen != at ||
        !same_io(got.expected, expected) || !same_io(got.actual, actual)) {
        pt_show(&got);
        pt_require(0, "negative control did not reject the expected access");
    }
}

static void trace_controls(void)
{
    const struct lane_regs *q = &regs[0];
    const uint32_t a = slot(q, 511);
    const struct pt_event first = IO('R', 2, q->cursor, 511), end = IO('E', 0, 0, 0);

    setup("control: failed cursor width", 0, 511);
    pt_add(first);
    denied(wide_cursor, PT_SHAPE, 0, first, IO('R', 4, q->cursor, 0));

    setup("control: failed release order", 0, 511);
    plant(a, owned);
    W(1, a + 11, 0);
    W(1, a + 10, 0);
    denied(early_release, PT_SHAPE, 0, IO('W', 1, a + 11, 0), IO('W', 1, a + 10, 0));
    slot_is(a, owned);

    setup("control: failed cursor write value", 0, 511);
    W(2, q->cursor, 0);
    denied(bad_wrap, PT_VALUE, 0, IO('W', 2, q->cursor, 0), IO('W', 2, q->cursor, 512));
    cursors(0, 511);

    setup("control: failed unmapped read", 0, 511);
    R(1, NO_MAP, 0);
    denied(unmapped, PT_UNMAPPED, 0, IO('R', 1, NO_MAP, 0), IO('R', 1, NO_MAP, 0));

    setup("control: failed extra probe", 0, 511);
    pt_add(first);
    denied(extra_probe, PT_EXTRA, 1, end, IO('R', 4, q->ring_cell, 0));

    setup("control: failed missing access", 0, 511);
    pt_add(first);
    denied(skip_access, PT_MISSING, 0, first, end);

    setup("control: unexpected free after scheduler returns refusal", 0, 511);
    expect_publish(0, &failure, failure.reply, 0);
    denied(premature_free, PT_EXTRA, 1, end, IO('F', 0, PT_FREE_PC, 0x0007));
}

int main(void)
{
    trace_controls();
    for (uint32_t lane = 0; lane < 2; ++lane) {
        unowned_at_entry(lane);
        zero_length(lane);
        handoff_case(lane, &success, 0);
        handoff_case(lane, &failure, 0);
        handoff_case(lane, &success, 1);
    }
    prefix_success_then_retry();
    quota(0, 256);
    quota(1, 1);
    puts("primary hosted regression: passed");
    return EXIT_SUCCESS;
}
