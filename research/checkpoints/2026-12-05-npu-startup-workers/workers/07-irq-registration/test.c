#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "irq_registration.h"
#include "w19.h"

#if !defined(W19_HOSTED) || defined(NDEBUG)
#error Build this fixture with W19_HOSTED and assertions enabled
#endif

#define GP         UINT32_C(0x210013a8) /* synthetic */
#define TABLE      UINT32_C(0x21001850)
#define OTHER      UINT32_C(0x0c003000)
#define CORE0      UINT32_C(0x0c002000)
#define DEFAULT_CB UINT32_C(0x8400309c)
#define UART_CB    UINT32_C(0x840047a0)
#define CB         UINT32_C(0x84008f6e)
#define LOG        UINT32_C(0x840048f4)
#define F_RANGE    UINT32_C(0x8401ab08)
#define F_OCCUPIED UINT32_C(0x8401ab30)
#define N_SLOT     UINT32_C(0x8401aa30)
#define N_ROUTE    UINT32_C(0x8401aa78)
#define R_OCCUPIED UINT32_C(0x12345678)
#define R_SLOT     UINT32_C(0x76543210)
#define R_ROUTE    UINT32_C(0x89abcdef)

enum op { READ, WRITE, CALL };
struct event {
    enum op op;
    uint32_t address;
    unsigned n;
    uint32_t args[4];
};
struct state {
    uint32_t slots[192], other[7], core0[7];
};
static struct state bus;
static struct event trace[8];
static unsigned used;

static void record(struct event e)
{
    assert(used < sizeof trace / sizeof trace[0]);
    trace[used++] = e;
}

static uint32_t *word_at(uint32_t a, unsigned width)
{
    assert(width == 4 && (a & 3u) == 0);
    if (a >= TABLE && a < TABLE + 192u * 4u)
        return &bus.slots[(a - TABLE) / 4u];
    if (a >= OTHER && a < OTHER + 7u * 4u)
        return &bus.other[(a - OTHER) / 4u];
    if (a >= CORE0 && a < CORE0 + 7u * 4u)
        return &bus.core0[(a - CORE0) / 4u];
    assert(0 && "unexpected access (no other registers are modeled)");
    return NULL;
}

uint32_t w19_read(uint32_t a, unsigned width)
{
    const uint32_t v = *word_at(a, width);
    record((struct event){READ, a, width, {v, 0u, 0u, 0u}});
    return v;
}

void w19_write(uint32_t a, unsigned width, uint32_t v)
{
    uint32_t *const p = word_at(a, width);
    record((struct event){WRITE, a, width, {v, 0u, 0u, 0u}});
    *p = v;
}

uint32_t w19_call(uint32_t a, unsigned n, uint32_t x, uint32_t y,
                  uint32_t z, uint32_t t)
{
    assert(a == LOG); /* No callback execution or other helper model. */
    record((struct event){CALL, a, n, {x, y, z, t}});
    if (x == F_OCCUPIED) {
        assert(n == 2);
        return R_OCCUPIED;
    }
    assert(x == F_RANGE && n == 4);
    if (y == N_SLOT)
        return R_SLOT;
    assert(y == N_ROUTE);
    return R_ROUTE;
}

static void reset_fixture(void)
{
    used = 0;
    for (unsigned i = 0; i < 192; ++i)
        bus.slots[i] = UART_CB;
    for (unsigned i = 0; i < 7; ++i) {
        bus.other[i] = UINT32_C(0x5a5a0101) + i;
        bus.core0[i] = UINT32_C(0xa5a50001) + 4u * i;
    }
}

static void state_is(const struct state *s)
{
    assert(memcmp(bus.slots, s->slots, sizeof bus.slots) == 0);
    assert(memcmp(bus.other, s->other, sizeof bus.other) == 0);
    assert(memcmp(bus.core0, s->core0, sizeof bus.core0) == 0);
}

static void event_is(unsigned i, enum op op, uint32_t a, unsigned n,
                     uint32_t x, uint32_t y, uint32_t z, uint32_t t)
{
    assert(i < used);
    const struct event *const e = &trace[i];
    assert(e->op == op && e->address == a && e->n == n);
    assert(e->args[0] == x && e->args[1] == y && e->args[2] == z && e->args[3] == t);
}

static void mem_is(unsigned i, enum op op, uint32_t address, uint32_t value)
{
    event_is(i, op, address, 4u, value, 0u, 0u, 0u);
}

/* Check both actual loads and the clear-before-set ordering. */
static void route_is(unsigned i, unsigned word, uint32_t bit,
                     uint32_t old_other, uint32_t old_core0)
{
    mem_is(i,      READ,  OTHER + 4u * word, old_other);
    mem_is(i + 1u, WRITE, OTHER + 4u * word, old_other & ~bit);
    mem_is(i + 2u, READ,  CORE0 + 4u * word, old_core0);
    mem_is(i + 3u, WRITE, CORE0 + 4u * word, old_core0 | bit);
}

static void namespace_cases(void)
{
    static const struct row {
        int32_t source;
        uint32_t slot_delta;
        unsigned word;
        uint32_t bit, prior;
    } rows[] = {
        {  0, 0x000, 0, 0x00000002, 0},
        { 30, 0x078, 0, 0x80000000, DEFAULT_CB},
        { 31, 0x07c, 1, 0x00000001, 0},
        { 32, 0x080, 1, 0x00000002, DEFAULT_CB},
        { 95, 0x17c, 3, 0x00000001, DEFAULT_CB}, /* s6: ID 96 */
        {190, 0x2f8, 5, 0x80000000, 0},
        {191, 0x2fc, 6, 0x00000001, DEFAULT_CB}, /* ID 192, seventh word */
    };
    for (unsigned i = 0; i < sizeof rows / sizeof rows[0]; ++i) {
        const struct row *r = &rows[i];
        reset_fixture();
        bus.slots[r->source] = r->prior;
        bus.other[r->word] |= r->bit;
        bus.core0[r->word] &= ~r->bit;
        struct state expected = bus;
        expected.slots[r->source] = CB;
        expected.other[r->word] &= ~r->bit;
        expected.core0[r->word] |= r->bit;

        const uint32_t ret = w19_irq_3254_at_gp(GP, r->source, CB);
        assert(used == 6 && ret == expected.core0[r->word]);
        mem_is(0, READ,  TABLE + r->slot_delta, r->prior);
        mem_is(1, WRITE, TABLE + r->slot_delta, CB);
        route_is(2, r->word, r->bit, expected.other[r->word] | r->bit,
                 expected.core0[r->word] & ~r->bit);
        state_is(&expected);
    }
}

static void boot_source_pair(void)
{
    reset_fixture();
    bus.slots[22] = bus.slots[8] = DEFAULT_CB;
    bus.other[0] = UINT32_MAX;
    bus.core0[0] = 1;
    struct state expected = bus;

    assert(w19_irq_3254_at_gp(GP, 22, UART_CB) == 0x00800001u);
    assert(used == 6);
    mem_is(0, READ,  TABLE + 0x58u, DEFAULT_CB);
    mem_is(1, WRITE, TABLE + 0x58u, UART_CB);
    route_is(2, 0, 0x00800000u, UINT32_MAX, 1u);

    used = 0; /* Keep both banks and slots. Source 8 must read the new words. */
    assert(w19_irq_3254_at_gp(GP, 8, CB) == 0x00800201u);
    assert(used == 6);
    mem_is(0, READ,  TABLE + 0x20u, DEFAULT_CB);
    mem_is(1, WRITE, TABLE + 0x20u, CB);
    route_is(2, 0, 0x00000200u, 0xff7fffffu, 0x00800001u);
    expected.slots[22] = UART_CB;
    expected.slots[8] = CB;
    expected.other[0] = 0xff7ffdffu;
    expected.core0[0] = 0x00800201u;
    state_is(&expected);
}

static void occupied_cases(void)
{
    const uint32_t bit = 0x200u;
    for (unsigned same = 0; same < 2; ++same) {
        reset_fixture();
        /* A different callback is refused even when routing has to change.
         * The exact same callback is also refused; unchanged RMWs still write.
         */
        const uint32_t callback = same ? UART_CB : CB;
        const uint32_t old_other = same ? 0x81u : 0x281u;
        const uint32_t old_core0 = same ? 0x241u : 0x41u;
        bus.other[0] = old_other;
        bus.core0[0] = old_core0;
        struct state expected = bus;
        expected.other[0] = 0x81u;
        expected.core0[0] = 0x241u;

        assert(w19_irq_3254_at_gp(GP, 8, callback) == 0x241u);
        assert(used == 6);
        mem_is(0, READ, TABLE + 0x20u, UART_CB);
        event_is(1, CALL, LOG, 2u, F_OCCUPIED, 8u, 0u, 0u);
        route_is(2, 0, bit, old_other, old_core0);
        state_is(&expected);
    }
}

static void leaf_results(void)
{
    reset_fixture();
    bus.slots[31] = 0;
    struct state expected = bus;
    expected.slots[31] = CB;
    assert(w19_irq_3106_at_gp(GP, 31, CB) == 31u);
    assert(used == 2);
    mem_is(0, READ,  TABLE + 0x7cu, 0);
    mem_is(1, WRITE, TABLE + 0x7cu, CB);
    state_is(&expected);

    used = 0;
    assert(w19_irq_3106_at_gp(GP, 31, UART_CB) == R_OCCUPIED);
    assert(used == 2);
    mem_is(0, READ, TABLE + 0x7cu, CB);
    event_is(1, CALL, LOG, 2u, F_OCCUPIED, 31u, 0u, 0u);
    state_is(&expected);

    used = 0;
    assert(w19_irq_3106_at_gp(GP, 192, CB) == R_SLOT);
    assert(w19_irq_3200(192) == R_ROUTE);
    assert(used == 2);
    event_is(0, CALL, LOG, 4u, F_RANGE, N_SLOT, 192u, 191u);
    event_is(1, CALL, LOG, 4u, F_RANGE, N_ROUTE, 192u, 191u);
    state_is(&expected);
}

static void high_sources(void)
{
    static const int32_t sources[] = {192, INT32_MAX};
    for (unsigned i = 0; i < sizeof sources / sizeof sources[0]; ++i) {
        reset_fixture();
        const struct state before = bus;
        const int32_t src = sources[i];
        assert(w19_irq_3254_at_gp(GP, src, CB) == R_ROUTE);
        assert(used == 2); /* Both diagnostics, no table or controller access. */
        event_is(0, CALL, LOG, 4u, F_RANGE, N_SLOT, (uint32_t)src, 191u);
        event_is(1, CALL, LOG, 4u, F_RANGE, N_ROUTE, (uint32_t)src, 191u);
        state_is(&before);
    }
}

int main(void)
{
    namespace_cases();
    boot_source_pair();
    occupied_cases();
    leaf_results();
    high_sources();
    return 0;
}
