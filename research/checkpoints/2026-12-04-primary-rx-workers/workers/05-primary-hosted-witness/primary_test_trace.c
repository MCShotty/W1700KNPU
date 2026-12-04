/* Hosted trace driver, not part of primary.c. No numeric address is dereferenced. */
#ifndef RXP_TEST
#error Build the candidate and these tests with -DRXP_TEST
#endif
#include "primary.h"
#include "primary_test_trace.h"

#include <inttypes.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>

#define LEN(a) (sizeof(a) / sizeof((a)[0]))
struct region { uint32_t base; size_t length; uint8_t *data; };
static struct {
    const char *label;
    uint32_t lane;
    struct region map[12];
    struct pt_event script[5000];
    size_t mapped, length, seen;
    int active;
    jmp_buf escape;
    enum pt_status status;
    struct pt_event actual;
} trace;

void pt_require(int condition, const char *message)
{
    if (!condition) {
        fprintf(stderr, "%s lane=%" PRIu32 " event=%zu/%zu: %s\n",
                trace.label, trace.lane, trace.seen, trace.length, message);
        exit(EXIT_FAILURE);
    }
}

void pt_rearm(const char *label)
{
    pt_require(!trace.active, "cannot replace an active transcript");
    trace.label = label;
    trace.length = trace.seen = 0;
}

void pt_begin(const char *label, uint32_t lane)
{
    pt_rearm(label);
    trace.lane = lane;
    trace.mapped = 0;
}

void pt_map(uint32_t base, uint8_t *data, size_t length)
{
    pt_require(length && length <= (UINT64_C(1) << 32) - base &&
               trace.mapped < LEN(trace.map), "invalid fixture span");
    for (size_t i = 0; i < trace.mapped; ++i) {
        const struct region *r = &trace.map[i];
        pt_require((uint64_t)base + length <= r->base ||
                   (uint64_t)r->base + r->length <= base, "overlapping fixture spans");
    }
    trace.map[trace.mapped++] = (struct region){base, length, data};
}

static uint8_t *span(unsigned bytes, uint32_t address)
{
    if (bytes != 1 && bytes != 2 && bytes != 4)
        return NULL;
    for (size_t i = 0; i < trace.mapped; ++i) {
        const struct region *r = &trace.map[i];
        if (address >= r->base && (uint64_t)(address - r->base) + bytes <= r->length)
            return r->data + (address - r->base);
    }
    return NULL;
}

static uint32_t load_le(const uint8_t *p, unsigned bytes)
{
    uint32_t word = 0;
    for (unsigned i = 0; i < bytes; ++i)
        word |= (uint32_t)p[i] << (8u * i);
    return word;
}

static void store_le(uint8_t *p, unsigned bytes, uint32_t word)
{
    for (unsigned i = 0; i < bytes; ++i)
        p[i] = (uint8_t)(word >> (8u * i));
}

void pt_put(unsigned bytes, uint32_t address, uint32_t word)
{
    uint8_t *p = span(bytes, address);
    pt_require(p != NULL, "fixture seed/patch has no backing bytes");
    store_le(p, bytes, word);
}

void pt_eq(unsigned bytes, uint32_t address, uint32_t want, const char *what)
{
    const uint8_t *p = span(bytes, address);
    pt_require(p != NULL, "fixture postcondition has no backing bytes");
    uint32_t got = load_le(p, bytes);
    if (got != want) {
        fprintf(stderr, "%s lane=%" PRIu32 " event=%zu/%zu: %s: %uB @ 0x%08" PRIx32
                " expected 0x%08" PRIx32 ", got 0x%08" PRIx32 "\n",
                trace.label, trace.lane, trace.seen, trace.length, what,
                bytes, address, want, got);
        exit(EXIT_FAILURE);
    }
}

void pt_add(struct pt_event event)
{
    pt_require(trace.length < LEN(trace.script), "transcript capacity exceeded");
    trace.script[trace.length++] = event;
}

void pt_after(unsigned bytes, uint32_t address, uint32_t word)
{
    pt_require(trace.length != 0, "patch without an event");
    struct pt_event *e = &trace.script[trace.length - 1];
    pt_require(!e->patch_bytes && !e->park && span(bytes, address) != NULL,
               "duplicate, parked, or unmapped fixture patch");
    e->patch_bytes = bytes;
    e->patch_address = address;
    e->patch_value = word;
}

static _Noreturn void stop(enum pt_status status, struct pt_event event)
{
    trace.status = status;
    trace.actual = event;
    longjmp(trace.escape, 1);
}

static const struct pt_event *need(struct pt_event got)
{
    pt_require(trace.active, "callback outside hosted run");
    if (trace.seen == trace.length)
        stop(PT_EXTRA, got);
    const struct pt_event *e = &trace.script[trace.seen];
    if (got.kind != e->kind || got.bytes != e->bytes || got.address != e->address)
        stop(PT_SHAPE, got);
    return e;
}

static void accept(const struct pt_event *e)
{
    ++trace.seen;
    if (e->patch_bytes)
        pt_put(e->patch_bytes, e->patch_address, e->patch_value);
}

static uint32_t read_event(unsigned bytes, uint32_t address)
{
    struct pt_event got = {.kind='R', .bytes=bytes, .address=address};
    const struct pt_event *e = need(got);
    const uint8_t *p = span(bytes, address);
    if (!p)
        stop(PT_UNMAPPED, got);
    got.value = load_le(p, bytes);
    if (got.value != e->value)
        stop(PT_VALUE, got);
    accept(e);
    return got.value;
}

static void write_event(unsigned bytes, uint32_t address, uint32_t word)
{
    struct pt_event got = {.kind='W', .bytes=bytes, .address=address, .value=word};
    const struct pt_event *e = need(got);
    if (word != e->value)
        stop(PT_VALUE, got);
    uint8_t *p = span(bytes, address);
    if (!p)
        stop(PT_UNMAPPED, got);
    store_le(p, bytes, word);
    accept(e);
}

uint8_t rxp_u8(uint32_t a) { return (uint8_t)read_event(1, a); }
uint16_t rxp_u16(uint32_t a) { return (uint16_t)read_event(2, a); }
uint32_t rxp_u32(uint32_t a) { return read_event(4, a); }
void rxp_w8(uint32_t a, uint8_t v) { write_event(1, a, v); }
void rxp_w16(uint32_t a, uint16_t v) { write_event(2, a, v); }
void rxp_w32(uint32_t a, uint32_t v) { write_event(4, a, v); }

/* These are controlled leaf boundaries, not models of the scheduler/free
 * implementations. Only explicitly scripted fixture patches affect memory. */
uint32_t rxp_publish(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3,
                     uint32_t a4, uint32_t a5, uint32_t a6, uint32_t a7, uint32_t a8)
{
    struct pt_event got = {.kind='P', .address=PT_PUBLISH_PC,
                           .args={a0, a1, a2, a3, a4, a5, a6, a7, a8}};
    const struct pt_event *e = need(got);
    for (size_t i = 0; i < LEN(got.args); ++i)
        if (got.args[i] != e->args[i])
            stop(PT_VALUE, got);
    accept(e);
    if (e->park)
        stop(PT_PARKED, got); /* Do not return to rxp_consume. */
    return e->value;
}

void rxp_free(uint32_t id)
{
    struct pt_event got = {.kind='F', .address=PT_FREE_PC, .value=id};
    const struct pt_event *e = need(got);
    if (id != e->value)
        stop(PT_VALUE, got);
    accept(e);
}

#ifdef RXP_TEST_DEFER
void rxp_selected_defer0(void)
{
    const struct pt_event *e = need((struct pt_event){.kind='D', .address=PT_DEFER_SITE});
    pt_require(!e->park && !e->patch_bytes, "defer marker is control-only");
    accept(e);
}
#endif

struct pt_report pt_run(void (*entry)(uint32_t))
{
    pt_require(!trace.active, "nested hosted run");
    trace.seen = 0;
    trace.active = 1;
    /* State observed after longjmp is static, not a changed automatic local. */
    if (setjmp(trace.escape) == 0) {
        entry(trace.lane);
        trace.status = trace.seen == trace.length ? PT_RETURNED : PT_MISSING;
        trace.actual = (struct pt_event){.kind='E'};
    }
    trace.active = 0;
    size_t at = trace.status == PT_PARKED ? trace.seen - 1 : trace.seen;
    struct pt_event expected = at < trace.length ? trace.script[at]
                                                : (struct pt_event){.kind='E'};
    return (struct pt_report){trace.label, trace.lane, trace.status, at,
                              trace.seen, trace.length, expected, trace.actual};
}

static void show_event(const char *label, const struct pt_event *e, int is_expected,
                       enum pt_status status)
{
    fprintf(stderr, "  %s: %c", label, e->kind);
    if (e->kind != 'E')
        fprintf(stderr, " %uB @ 0x%08" PRIx32, e->bytes, e->address);
    if (e->kind == 'P') {
        for (size_t i = 0; i < LEN(e->args); ++i)
            fprintf(stderr, " arg%zu=0x%08" PRIx32, i + 1, e->args[i]);
        if (is_expected && e->park)
            fputs(" (does not return)", stderr);
        else if (is_expected)
            fprintf(stderr, " -> 0x%08" PRIx32, e->value);
    } else if (e->kind == 'W' || e->kind == 'F' ||
               (e->kind == 'R' && (is_expected || status == PT_VALUE))) {
        fprintf(stderr, " value=0x%08" PRIx32, e->value);
    }
    fputc('\n', stderr);
}

void pt_show(const struct pt_report *report)
{
    static const char *const names[] = {
        [PT_RETURNED] = "returned", [PT_PARKED] = "scheduler did not return",
        [PT_EXTRA] = "unexpected access/call after end of transcript",
        [PT_MISSING] = "returned before completing transcript",
        [PT_SHAPE] = "wrong event kind/address/width or order",
        [PT_VALUE] = "wrong value/arguments",
        [PT_UNMAPPED] = "access has no backing bytes"
    };
    fprintf(stderr, "%s lane=%" PRIu32 " event=%zu/%zu (matched %zu): %s\n",
            report->label, report->lane, report->at, report->length, report->seen,
            names[report->status]);
    show_event("expected", &report->expected, 1, report->status);
    show_event("actual", &report->actual, 0, report->status);
}
