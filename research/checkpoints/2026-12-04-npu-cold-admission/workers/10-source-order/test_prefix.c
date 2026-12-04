/* Independent hosted trace for prefix.c; build command and RV32 PCs in CORRECTNESS.md. */
#ifndef W17_HOSTED
#error Compile prefix.c and test_prefix.c with -DW17_HOSTED
#endif
#include "prefix.h"

#include <inttypes.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>

#define T_BASE_CELL UINT32_C(0x3e9030fc)
#define T_DESC0     UINT32_C(0x3e9021ec)
#define T_DESC1     UINT32_C(0x3e90459c)
#define T_FMT0      UINT32_C(0x8401cd1c)
#define T_FMT1      UINT32_C(0x8401cd4c)
#define T_FUNCTION  UINT32_C(0x8401c370)

enum step {
    S_FIRST, S_SECOND, S_R3, S_L3, S_W3, S_D0, S_R4, S_L4, S_W4, S_D1,
    S_PRIMARY, S_AUX, S_RX, S_END
};

/* Exact trace shapes, indexed by which selector misses (bit 0 = 3, bit 1 = 4). */
static const enum step paths[4][S_END + 1] = {
    {S_FIRST, S_SECOND, S_R3, S_L3, S_W3,       S_R4, S_L4, S_W4,
     S_PRIMARY, S_AUX, S_RX, S_END},
    {S_FIRST, S_SECOND, S_R3, S_L3, S_W3, S_D0, S_R4, S_L4, S_W4,
     S_PRIMARY, S_AUX, S_RX, S_END},
    {S_FIRST, S_SECOND, S_R3, S_L3, S_W3,       S_R4, S_L4, S_W4, S_D1,
     S_PRIMARY, S_AUX, S_RX, S_END},
    {S_FIRST, S_SECOND, S_R3, S_L3, S_W3, S_D0, S_R4, S_L4, S_W4, S_D1,
     S_PRIMARY, S_AUX, S_RX, S_END},
};

struct fixture {
    const char *name;
    unsigned misses;
    uint32_t epoch, desc[2], rx_reply;
};

/* Consecutive returning invocations, without reseeding the model between calls. */
static const struct fixture cases[] = {
    {"both hit",                   0, 1, {0x80000000u, 0xaffed000u}, 0},
    {"miss 3 / hit 4",             1, 2, {0,           0xbabc1000u}, 0x80000000u},
    {"both hit after miss 3",      0, 3, {0x92003000u, 0x83124000u}, 0xeffba725u},
    {"hit 3 / miss 4",             2, 4, {0xb0006000u, 0          }, 0},
    {"both hit after miss 4",      0, 5, {0x91009000u, 0x97008000u}, UINT32_MAX},
    {"both miss",                  3, 6, {0,           0          }, 0x01234567u},
    {"both hit after both miss",   0, 7, {0x9000a000u, 0xab000000u}, 0x00010000u},
};

struct event {
    char kind;
    uint32_t arg[3];
    uint32_t reply, new_base; /* nonzero new_base is a callback's fixture mutation */
};

struct backing { uint32_t base, desc[2]; };
static struct backing cells;
static struct event trace[S_END];
static const enum step *order;
static const char *label;
static size_t seen, length;
static enum step hold;
static jmp_buf boundary;
static int rejection_control;
enum { HELD = 1, REJECTED = 2 };

static _Noreturn void fail(const char *why)
{
    fprintf(stderr, "%s: after %zu matching event(s): %s\n", label, seen, why);
    exit(EXIT_FAILURE);
}

static void word_eq(const char *what, uint32_t got, uint32_t want)
{
    if (got == want)
        return;
    fprintf(stderr, "%s: got 0x%08" PRIx32 ", expected 0x%08" PRIx32 "\n", what, got, want);
    fail("word mismatch");
}

static void show(const char *tag, const struct event *e)
{
    fprintf(stderr, "%s: %c(0x%08" PRIx32 ",0x%08" PRIx32 ",0x%08" PRIx32 ")\n",
            tag, e->kind, e->arg[0], e->arg[1], e->arg[2]);
}

static uint32_t take(char kind, uint32_t a, uint32_t b, uint32_t c)
{
    const struct event actual = {.kind = kind, .arg = {a, b, c}};
    if (seen == length) {
        show("extra", &actual);
        fail("no events allowed after the last helper entry");
    }
    const struct event *e = &trace[seen];
    if (kind != e->kind || a != e->arg[0] || b != e->arg[1] || c != e->arg[2]) {
        show("expected", e);
        show("observed", &actual);
        fail("wrong operation, order, argument, or word value");
    }
    if (order[seen++] == hold)
        longjmp(boundary, HELD); /* Count entry, not return; apply no reply or fixture mutation. */
    if (e->new_base != 0)
        cells.base = e->new_base;
    return e->reply;
}

static _Noreturn void forbidden(char kind, uint32_t address)
{
    if (rejection_control)
        longjmp(boundary, REJECTED);
    fprintf(stderr, "%c denied at 0x%08" PRIx32 "\n", kind, address);
    fail("outside the prefix's access/diagnostic whitelist");
}

/* External contract hooks. No linked gate, wrapper, or barrier stand-in. */
uint32_t w17_read32(uint32_t address)
{
    if (address != T_BASE_CELL)
        forbidden('R', address);
    const uint32_t value = cells.base;
    (void)take('R', address, value, 0);
    return value;
}

void w17_write32(uint32_t address, uint32_t value)
{
    /* Deny EVERY other address, even a store of zero or of the previous value. */
    if (address != T_DESC0 && address != T_DESC1)
        forbidden('W', address);
    (void)take('W', address, value, 0);
    cells.desc[address == T_DESC1] = value;
}

uint32_t w17_first(void)        { return take('F', 0, 0, 0); }
uint32_t w17_second(void)       { return take('S', 0, 0, 0); }
uint32_t w17_primary_init(void) { return take('P', 0, 0, 0); }
uint32_t w17_aux_init(void)     { return take('A', 0, 0, 0); }
uint32_t w17_rx_init(void)      { return take('X', 0, 0, 0); }

uint32_t w17_lookup(uint32_t base, uint32_t one, uint32_t selector)
{
    return take('L', base, one, selector);
}

void w17_diag(uint32_t fmt, uint32_t function, uint32_t zero)
{
    if (fmt != T_FMT0 && fmt != T_FMT1)
        forbidden('D', fmt);
    (void)take('D', fmt, function, zero);
}

static void arm(const struct fixture *f, const char *name, enum step stop)
{
    const uint32_t delta = f->epoch << 16;
    const uint32_t base3 = 0x90aa3000u + delta, base4 = 0xa55a4000u + delta;
    const struct event by_step[S_END] = {
        [S_FIRST]   = {.kind = 'F', .reply = 0x10100000u | f->epoch, .new_base = 0x817e0000u + delta},
        [S_SECOND]  = {.kind = 'S', .reply = 0xe0200000u | f->epoch, .new_base = base3},
        [S_R3]      = {.kind = 'R', .arg = {T_BASE_CELL, base3}},
        [S_L3]      = {.kind = 'L', .arg = {base3, 1, 3}, .reply = f->desc[0],
                       .new_base = (f->misses & 1u) ? 0xbad71000u + delta : base4},
        [S_W3]      = {.kind = 'W', .arg = {T_DESC0, f->desc[0]}},
        [S_D0]      = {.kind = 'D', .arg = {T_FMT0, T_FUNCTION, 0}, .new_base = base4},
        [S_R4]      = {.kind = 'R', .arg = {T_BASE_CELL, base4}},
        [S_L4]      = {.kind = 'L', .arg = {base4, 1, 4}, .reply = f->desc[1]},
        [S_W4]      = {.kind = 'W', .arg = {T_DESC1, f->desc[1]}},
        [S_D1]      = {.kind = 'D', .arg = {T_FMT1, T_FUNCTION, 0}},
        [S_PRIMARY] = {.kind = 'P', .reply = 0x90300000u | f->epoch},
        [S_AUX]     = {.kind = 'A', .reply = 0x00400000u | f->epoch},
        [S_RX]      = {.kind = 'X', .reply = f->rx_reply},
    };
    label = name;
    hold = stop;
    order = paths[f->misses];
    seen = 0;
    for (length = 0; order[length] != S_END; ++length)
        trace[length] = by_step[order[length]];
}

static void seed(void)
{
    cells = (struct backing){.base = 0x87876000u, .desc = {0x5aa55000u, 0x6bb66000u}};
}

static void run(const struct fixture *f, const char *name, enum step stop,
                size_t held_entries, unsigned stored)
{
    const struct backing before = cells;
    arm(f, name, stop);
    switch (setjmp(boundary)) {
    case 0: {
        const uint32_t reply = w17_setup_prefix();
        if (stop != S_END)
            fail("prefix returned instead of reaching the held helper");
        if (seen != length)
            fail("prefix returned with missing events");
        word_eq("prefix result (RX helper's a0)", reply, f->rx_reply);
        break;
    }
    case HELD:
        if (stop == S_END || seen != held_entries)
            fail("held at the wrong trace boundary");
        break;
    default:
        fail("unexpected control outcome during candidate run");
    }
    word_eq("descriptor cell 0", cells.desc[0], (stored & 1u) ? f->desc[0] : before.desc[0]);
    word_eq("descriptor cell 1", cells.desc[1], (stored & 2u) ? f->desc[1] : before.desc[1]);
}

/* Exercise only the rejection hooks, not the candidate. No target address is dereferenced. */
static void must_reject(char kind, uint32_t address, const char *name)
{
    const struct backing before = cells;
    arm(&cases[0], name, S_END);
    rejection_control = 1;
    switch (setjmp(boundary)) {
    case 0:
        if (kind == 'W')
            w17_write32(address, 1);
        else if (kind == 'R')
            (void)w17_read32(address);
        else
            w17_diag(address, 0, 0);
        fail("forbidden hook unexpectedly returned");
    case REJECTED:
        break;
    default:
        fail("unexpected control outcome during rejection probe");
    }
    rejection_control = 0;
    if (seen != 0)
        fail("forbidden event consumed trace");
    word_eq("lookup base after rejected probe", cells.base, before.base);
    word_eq("descriptor cell 0 after rejected probe", cells.desc[0], before.desc[0]);
    word_eq("descriptor cell 1 after rejected probe", cells.desc[1], before.desc[1]);
}

int main(void)
{
    static const uint32_t denied_writes[] = {
        0x3e904718u, 0x3e904714u, 0x3e904710u, 0x3e90470cu, /* selected gate aliases */
        0x3e904728u, 0x3e904724u, 0x3e90472cu,             /* counts and installed byte address */
        0x3e904708u,                                       /* wrapper start */
        0x55aa0000u,                                       /* synthetic unknown address, not a feature register */
    };
    seed();
    for (size_t i = 0; i < sizeof denied_writes / sizeof denied_writes[0]; ++i)
        must_reject('W', denied_writes[i], "control: non-prefix store");
    must_reject('R', 0x1ec0d0a0u, "control: gate MMIO sample");
    must_reject('D', 0x8401cd7cu, "control: wrapper host-adaptor error");
    must_reject('D', 0x8401cdacu, "control: wrapper finish");

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i)
        run(&cases[i], cases[i].name, S_END, 0, 3);

    /* Both-miss path: cut at callback entry and verify which stores already happened. */
    static const struct cut {
        const char *name;
        enum step step;
        size_t entries;
        unsigned stored;
    } cuts[] = {
        {"held first",     S_FIRST,    1, 0},
        {"held second",    S_SECOND,   2, 0},
        {"held lookup 3",  S_L3,       4, 0},
        {"held diag 0",    S_D0,       6, 1},
        {"held lookup 4",  S_L4,       8, 1},
        {"held diag 1",    S_D1,      10, 3},
        {"held primary",   S_PRIMARY, 11, 3},
        {"held auxiliary", S_AUX,     12, 3},
        {"held RX",        S_RX,      13, 3},
    };
    for (size_t i = 0; i < sizeof cuts / sizeof cuts[0]; ++i) {
        seed();
        run(&cases[5], cuts[i].name, cuts[i].step, cuts[i].entries, cuts[i].stored);
    }
    seed();
    run(&cases[0], "held RX after both hit", S_RX, 11, 3);

    puts("cold prefix hosted regression: passed");
    return EXIT_SUCCESS;
}
