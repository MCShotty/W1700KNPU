#if !defined(W19_HOSTED) || defined(NDEBUG)
#error "Build the hosted test with assertions enabled"
#endif
#include "aux_recycle.h"
#include "w19.h"
#include <assert.h>
#include <stddef.h>

uint32_t w19_aux_service_8f6e(uint32_t entry_a0);

/* Independent trace oracle. The GP, ring and stats bases are synthetic. */
#define T_GP        0x20000000u
#define T_RING      0x20010000u
#define T_STATS     0x20020000u
#define T_INDEX     (T_GP + 0x7d8u)
#define T_BASE      (T_GP + 0x7e0u)
#define T_TOTAL     (T_GP + 0x7e4u)
#define T_STATS_PTR 0x3e901f08u
#define T_TABLE_PTR 0x3e90396cu
#define T_LOCK_ARG  0x3e901ba8u
#define T_64B4      0x840064b4u
#define T_651C      0x8400651cu
#define T_4D0E      0x84004d0eu
#define T_B074      0x8400b074u
#define T_AC30      0x8400ac30u
#define T_COUNT     0x1fb50fe4u
#define T_STATUS    0x1fb50fe0u
#define T_DATA      0x1fb50fdcu
#define ENTRY_A0    0xe781b23cu

struct step {
    enum { READ, WRITE, CALL } op;
    uint32_t address;
    unsigned n; /* Byte width for memory, register argument count for calls. */
    uint32_t result;
    uint32_t args[6]; /* Store value in args[0], or call arguments in order. */
};

#define R16(a, v) { READ, (a), 2u, (v), { 0u } }
#define R32(a, v) { READ, (a), 4u, (v), { 0u } }
#define W16(a, v) { WRITE, (a), 2u, 0u, { (v) } }
#define W32(a, v) { WRITE, (a), 4u, 0u, { (v) } }
#define C1(a, x, r) { CALL, (a), 1u, (r), { (x) } }
#define C3(a, x, y, z, r) { CALL, (a), 3u, (r), { (x), (y), (z) } }
#define C6(a, x, y, z, u, v, w, r) \
    { CALL, (a), 6u, (r), { (x), (y), (z), (u), (v), (w) } }
#define STEPS(a) (a), (sizeof(a) / sizeof((a)[0]))

static const struct step *trace;
static size_t cursor;
static size_t length;

static void start(const struct step *steps, size_t count)
{
    trace = steps;
    cursor = 0u;
    length = count;
}

static const struct step *take(unsigned op, uint32_t address, unsigned n)
{
    assert(cursor < length);
    const struct step *s = &trace[cursor++];
    assert((unsigned)s->op == op && s->address == address && s->n == n);
    return s;
}

static void finish(void)
{
    assert(cursor == length);
}

uint32_t w19_read(uint32_t address, unsigned width)
{
    const uint32_t result = take(READ, address, width)->result;
    assert(width == 4u || (width == 2u && result <= 0xffffu));
    return result;
}

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    assert(take(WRITE, address, width)->args[0] == value);
}

static const struct step *take_call(uint32_t address, unsigned n,
                                    const uint32_t *args)
{
    const struct step *s = take(CALL, address, n);
    for (unsigned i = 0; i < n; ++i) {
        assert(s->args[i] == args[i]);
    }
    return s;
}

uint32_t w19_call(uint32_t address, unsigned argc, uint32_t a0, uint32_t a1,
                  uint32_t a2, uint32_t a3)
{
    const uint32_t args[] = { a0, a1, a2, a3 };
    assert(argc <= 4u);
    const struct step *s = take_call(address, argc, args);
    uint32_t result;
    switch (address) {
    case T_4D0E:
        assert(argc == 1u);
        result = w19_aux_recycle_4d0e(a0);
        break;
    case T_B074:
        assert(argc == 3u);
        result = w19_aux_recycle_b074(a0, a1, a2);
        break;
    default:
        assert(argc == 1u && (address == T_64B4 || address == T_651C));
        return s->result;
    }
    assert(result == s->result);
    return result;
}

uint32_t w19_aux_call6(uint32_t address, uint32_t a0, uint32_t a1, uint32_t a2,
                      uint32_t a3, uint32_t a4, uint32_t a5)
{
    const uint32_t args[] = { a0, a1, a2, a3, a4, a5 };
    assert(address == T_AC30);
    return take_call(address, 6u, args)->result;
}

uint32_t w19_aux_read_gp(void)
{
    return T_GP;
}

void w19_fence(void)
{
    assert(0 && "unexpected fence in the observed paths");
}

static void check_callback(const struct step *steps, size_t count,
                           uint32_t expected)
{
    start(steps, count);
    assert(w19_aux_service_8f6e(ENTRY_A0) == expected);
    finish();
}

static void test_empty_and_initial_refusal(void)
{
    const struct step empty[] = { R32(T_COUNT, 0xa5a50000u) };
    const struct step refused[] = {
        R32(T_COUNT, 1u), R32(T_STATUS, 0x80019234u)
    };
    check_callback(STEPS(empty), ENTRY_A0);
    check_callback(STEPS(refused), ENTRY_A0);
}

static void test_pre_wrap_null_stats(void)
{
    const struct step steps[] = {
        C1(T_64B4, T_LOCK_ARG, 0u),
        R32(T_BASE, T_RING), R16(T_INDEX, 0x3ffeu), R32(T_TOTAL, 0x3ffeu),
        R32(T_STATS_PTR, 0u),
        W16(T_RING + 0x7ffcu, 0x1234u), W32(T_TOTAL, 0x3fffu),
        W16(T_INDEX, 0x3fffu), C1(T_651C, T_LOCK_ARG, 0x91234567u)
    };
    start(STEPS(steps));
    assert(w19_aux_recycle_4d0e(0xcafe1234u) == 0x91234567u);
    finish();
}

static void test_indexed_zero_result(void)
{
    const struct step steps[] = {
        R32(T_COUNT, 0xa5a50001u), R32(T_STATUS, 0x4000fffeu),
        R32(T_DATA, 0xb7ed1357u), C3(T_B074, 0xfffffffeu, 0x1357u, 0xdu, 0u),
        R32(T_TABLE_PTR, 0xc1234000u), R32(0x41233000u, 0xfffdabcdu),
        C6(T_AC30, 0xfffffffeu, 0x3579u, 0x1357u, 0xdu, 1u, 2u, 0u),
        R32(T_STATS_PTR, T_STATS), R32(T_STATS + 8u, 17u), W32(T_STATS + 8u, 18u),
        W32(T_STATUS, 0x40000000u)
    };
    check_callback(STEPS(steps), 0u);
}

static void test_fallback_wrap_direct_and_later_refusal(void)
{
    const struct step steps[] = {
        R32(T_COUNT, 3u), R32(T_STATUS, 7u), R32(T_DATA, 0xffffeeeeu),
        C3(T_B074, 7u, 0xeeeeu, 0x1fu, 0x80000000u),
        R32(T_TABLE_PTR, 0x01234000u), R32(0x41237800u, 0xfedc0007u),
        C6(T_AC30, 7u, 0u, 0xeeeeu, 0x1fu, 1u, 2u, 0x80000000u),
        R32(T_STATS_PTR, T_STATS), R32(T_STATS + 8u, 41u), W32(T_STATS + 8u, 42u),
        /* Nonzero a0 selects fallback. The entry delegate's -1 is ignored. */
        C1(T_4D0E, 7u, 0x8d123456u), C1(T_64B4, T_LOCK_ARG, UINT32_MAX),
        R32(T_BASE, T_RING), R16(T_INDEX, 0x3fffu), R32(T_TOTAL, UINT32_MAX),
        R32(T_STATS_PTR, T_STATS), W16(T_RING + 0x7ffeu, 7u), W32(T_TOTAL, 0u),
        R32(T_STATS + 0x18u, UINT32_MAX), W32(T_STATS + 0x18u, 0u),
        W16(T_INDEX, 0u), C1(T_651C, T_LOCK_ARG, 0x8d123456u),
        R32(T_STATS_PTR, T_STATS), R32(T_STATS + 0xcu, 19u), W32(T_STATS + 0xcu, 20u),
        W32(T_STATUS, 0x40000000u),
        /* Bit 16 goes straight to the ring, using the wrapped first position. */
        R32(T_STATUS, 0x00019234u), C1(T_4D0E, 0x9234u, 0x7dac0102u),
        C1(T_64B4, T_LOCK_ARG, 0u),
        R32(T_BASE, T_RING), R16(T_INDEX, 0u), R32(T_TOTAL, 0u), R32(T_STATS_PTR, T_STATS),
        W16(T_RING, 0x9234u), W32(T_TOTAL, 1u),
        R32(T_STATS + 0x18u, 0u), W32(T_STATS + 0x18u, 1u),
        W16(T_INDEX, 1u), C1(T_651C, T_LOCK_ARG, 0x7dac0102u),
        R32(T_STATS_PTR, T_STATS), R32(T_STATS + 4u, 5u), W32(T_STATS + 4u, 6u),
        W32(T_STATUS, 0x40000000u),
        /* One unit of budget is left; refuse without another dispatch or ACK. */
        R32(T_STATUS, 0x80000000u)
    };
    check_callback(STEPS(steps), 0x7dac0102u);
}

int main(void)
{
    test_empty_and_initial_refusal();
    test_pre_wrap_null_stats();
    test_indexed_zero_result();
    test_fallback_wrap_direct_and_later_refusal();
    return 0;
}
