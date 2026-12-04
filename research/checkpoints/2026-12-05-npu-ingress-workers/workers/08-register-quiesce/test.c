#if !defined(W19_HOSTED) || defined(NDEBUG)
#error "Build this test only with W19_HOSTED and assertions enabled"
#endif

#include <assert.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#include "routine.h"
#include "w19.h"

enum operation { READ, CALL };
struct step {
    enum operation op;
    uint32_t address;
    unsigned width_or_argc;
    uint32_t a0;
    uint32_t result;
    bool cut;
};

static const struct step *script;
static size_t count, cursor;
static jmp_buf observer;

static uint32_t observe(enum operation op, uint32_t addr, unsigned n, uint32_t a0)
{
    assert(cursor < count);
    const struct step *s = &script[cursor++];
    assert(s->op == op && s->address == addr);
    assert(s->width_or_argc == n && s->a0 == a0);
    if (s->cut)
        longjmp(observer, 1); /* Stop before delivering the next value or call. */
    return s->result;
}

uint32_t w19_read(uint32_t address, unsigned width)
{
    return observe(READ, address, width, 0);
}

uint32_t w19_call(uint32_t address, unsigned argc, uint32_t a0,
                  uint32_t a1, uint32_t a2, uint32_t a3)
{
    /* No claims about incidental native registers other than a0. */
    (void)a1;
    (void)a2;
    (void)a3;
    return observe(CALL, address, argc, a0);
}

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    (void)address;
    (void)width;
    (void)value;
    assert(0 && "unexpected external write");
}

void w19_fence(void)
{
    assert(0 && "unexpected fence");
}

static void run(uint32_t (*entry)(void), const struct step *steps, size_t n,
                bool expect_cut, uint32_t want_a0)
{
    script = steps;
    count = n;
    cursor = 0;
    if (setjmp(observer) == 0) {
        const uint32_t actual = entry();
        assert(!expect_cut);
        assert(actual == want_a0);
    } else {
        assert(expect_cut);
    }
    assert(cursor == count);
}

/* Literals independent of routine.c. R/W here mean read/wait, not write. */
#define R(addr, value) { READ, UINT32_C(addr), 4, 0, UINT32_C(value), false }
#define LIVE(v) R(0x1fb5080c, v)
#define SHADOW(v) R(0x3e9046c0, v)
#define STATUS(v) R(0x1fb50fe4, v)
#define DELAY_A0 UINT32_C(0x3e8)
#define W(ms) { CALL, UINT32_C(0x84003712), 1, ms, DELAY_A0, false }
#define CUT_WAIT(ms) { CALL, UINT32_C(0x84003712), 1, ms, 0, true }
#define CUT_STATUS { READ, UINT32_C(0x1fb50fe4), 4, 0, 0, true }
#define TAIL_A0 UINT32_C(0x8a91b2c3) /* Opaque synthetic callee residue. */
#define TAIL { CALL, UINT32_C(0x84004e1c), 0, DELAY_A0, TAIL_A0, false }
#define INPUT_A0 UINT32_C(0x12345678)
#define RUN(fn, steps, cut, value) run(fn, steps, sizeof(steps) / sizeof((steps)[0]), cut, value)

static uint32_t enter_990e(void)
{
    return w19_990e(INPUT_A0);
}

static void test_990e(void)
{
    static const struct step immediate[] = {
        LIVE(0xfabc4321), SHADOW(0xfabc4321),
    };
    static const struct step late[] = {
        LIVE(0x11110042), SHADOW(0x22220042), /* Equal low halves are insufficient. */
        W(10), LIVE(0x33330042), SHADOW(0x44440042),
        W(10), LIVE(0x55550042), SHADOW(0x55550042), /* Both loads must refresh. */
    };
    static const struct step pending[] = {
        LIVE(0x010000ab), SHADOW(0x020000ab),
        W(10), LIVE(0x010000ab), SHADOW(0x020000ab),
        W(10), LIVE(0x010000ab), SHADOW(0x020000ab),
        CUT_WAIT(10),
    };
    RUN(enter_990e, immediate, false, INPUT_A0);
    RUN(enter_990e, late, false, DELAY_A0);
    RUN(enter_990e, pending, true, 0);
}

static void test_9960(void)
{
    static const struct step immediate[] = {
        W(100), STATUS(0xabcd0000), /* High bits do not prevent arming. */
        W(100), STATUS(0x34560000),
        W(100), TAIL, /* No read after the terminal wait. */
    };
    static const struct step late[] = {
        W(100), STATUS(0x00128000), /* Low bit 15 alone is busy. */
        W(100), STATUS(0xbeef0001),
        W(100), STATUS(0xbeef0000), /* Inner clear, not the exit. */
        W(100), STATUS(0xaaaa0002), /* Outer recheck, busy again. */
        W(100), STATUS(0xaaaa0000),
        W(100), STATUS(0x0bad0000), /* Armed outer clear. */
        W(100), TAIL,
    };
    static const struct step pending_busy[] = {
        W(100), STATUS(0x00008000),
        W(100), STATUS(0xfeed0001),
        W(100), STATUS(0x90000002),
        CUT_WAIT(100),
    };
    static const struct step pending_recheck[] = {
        W(100), STATUS(0x00000001),
        W(100), STATUS(0x99990000),
        W(100), CUT_STATUS, /* Inner clear and wait still require an outer load. */
    };
    RUN(w19_9960, immediate, false, TAIL_A0);
    RUN(w19_9960, late, false, TAIL_A0);
    RUN(w19_9960, pending_busy, true, 0);
    RUN(w19_9960, pending_recheck, true, 0);
}

int main(void)
{
    test_990e();
    test_9960();
    puts("Scripted WLAN poll traces matched");
    return 0;
}
