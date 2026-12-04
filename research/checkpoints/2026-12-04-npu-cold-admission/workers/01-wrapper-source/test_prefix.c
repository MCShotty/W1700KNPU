/* Hosted trace test. The words below are stub inputs, not mapped memory. */
#include "prefix.h"
#include <assert.h>

#if !defined(W17_HOSTED) || defined(NDEBUG)
#error "Build this test with W17_HOSTED and assertions enabled"
#endif

#define BASE_AT_3      0x3e900100u
#define BASE_AFTER_3   0x3e900200u
#define BASE_AFTER_DIAG 0x3e900300u

enum op { FIRST, SECOND, READ, LOOKUP, WRITE, DIAG, PRIMARY, AUX, RX };
struct event { enum op op; uint32_t a, b, c; };
static struct event trace[16];
static unsigned used, cursor;
static uint32_t pointer_word, reply[2], rx_reply;

static void record(enum op op, uint32_t a, uint32_t b, uint32_t c)
{
    assert(used < sizeof trace / sizeof trace[0]);
    trace[used++] = (struct event){op, a, b, c};
}

uint32_t w17_read32(uint32_t addr)
{
    record(READ, addr, pointer_word, 0);
    return pointer_word;
}

void w17_write32(uint32_t addr, uint32_t value)
{
    record(WRITE, addr, value, 0);
}

uint32_t w17_first(void) { record(FIRST, 0, 0, 0); return 0x11u; }
uint32_t w17_second(void)
{
    record(SECOND, 0, 0, 0);
    pointer_word = BASE_AT_3;
    return 0x22u;
}

uint32_t w17_lookup(uint32_t base, uint32_t one, uint32_t sel)
{
    record(LOOKUP, base, one, sel);
    if (sel == 3u) {
        pointer_word = BASE_AFTER_3;
        return reply[0];
    }
    assert(sel == 4u);
    return reply[1];
}

void w17_diag(uint32_t fmt, uint32_t func, uint32_t zero)
{
    record(DIAG, fmt, func, zero);
    if (fmt == 0x8401cd1cu)
        pointer_word = BASE_AFTER_DIAG;
}

uint32_t w17_primary_init(void) { record(PRIMARY, 0, 0, 0); return 0x33u; }
uint32_t w17_aux_init(void) { record(AUX, 0, 0, 0); return 0x44u; }
uint32_t w17_rx_init(void) { record(RX, 0, 0, 0); return rx_reply; }

static void expect(enum op op, uint32_t a, uint32_t b, uint32_t c)
{
    assert(cursor < used);
    const struct event *e = &trace[cursor++];
    assert(e->op == op && e->a == a && e->b == b && e->c == c);
}

static void run_case(uint32_t desc0, uint32_t desc1, uint32_t rx)
{
    const uint32_t base4 = desc0 ? BASE_AFTER_3 : BASE_AFTER_DIAG;
    used = cursor = 0;
    pointer_word = 0x3e900800u;
    reply[0] = desc0;
    reply[1] = desc1;
    rx_reply = rx;

    const uint32_t actual = w17_setup_prefix();
    assert(actual == rx);
    expect(FIRST, 0, 0, 0);
    expect(SECOND, 0, 0, 0);
    expect(READ, 0x3e9030fcu, BASE_AT_3, 0);
    expect(LOOKUP, BASE_AT_3, 1, 3);
    expect(WRITE, 0x3e9021ecu, desc0, 0);
    if (!desc0)
        expect(DIAG, 0x8401cd1cu, 0x8401c370u, 0);
    expect(READ, 0x3e9030fcu, base4, 0);
    expect(LOOKUP, base4, 1, 4);
    expect(WRITE, 0x3e90459cu, desc1, 0);
    if (!desc1)
        expect(DIAG, 0x8401cd4cu, 0x8401c370u, 0);
    expect(PRIMARY, 0, 0, 0);
    expect(AUX, 0, 0, 0);
    expect(RX, 0, 0, 0);
    assert(cursor == used);
}

int main(void)
{
    run_case(0x41003000u, 0x41004000u, 0x11223344u);
    run_case(0, 0x41004000u, 0x89abcde0u);
    run_case(0x41003000u, 0, 0);
    run_case(0, 0, 0xa17f2300u);
    return 0;
}
