#include <assert.h>
#include <stddef.h>
#include "ring_lookup.h"
#include "w19.h"

#ifdef NDEBUG
#error "test.c requires assertions"
#endif

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

enum event { END, W0, W1, W2, W3, W4, H1, H2, H3, H4, DIAG };

static const struct access {
    uint32_t address;
    unsigned width;
} accesses[] = {
    [W0] = {0x8401cf1cu, 4u},
    [W1] = {0x8401cf24u, 4u},
    [W2] = {0x8401cf2cu, 4u},
    [W3] = {0x8401cf34u, 4u},
    [W4] = {0x8401cf3cu, 4u},
    [H1] = {0x8401cf28u, 2u},
    [H2] = {0x8401cf30u, 2u},
    [H3] = {0x8401cf38u, 2u},
    [H4] = {0x8401cf40u, 2u},
    [DIAG] = {0x840048f4u, 0u},  /* Width 0 marks a call in the trace. */
};

/* Synthetic current IDs: 1, 2, 4, 0x8003, 3. */
static const struct row {
    uint32_t offset;
    uint16_t successor;
} initial[] = {
    {0x111u, 9u},  /* Decoy in the unread row-0 header. */
    {0x222u, 4u},
    {0x444u, 0x8003u},
    {0x555u, 3u},
    {0x333u, 0xffffu},
};

static struct row table[COUNT(initial)];
static const enum event *trace;
static uint32_t requested;
static int changing;

static void expect_access(uint32_t address, unsigned width)
{
    const enum event e = *trace++;
    assert(e != END);
    assert(address == accesses[e].address && width == accesses[e].width);
}

uint32_t w19_read(uint32_t address, unsigned width)
{
    expect_access(address, width);
    assert(address >= 0x8401cf1cu);
    const uint32_t rel = address - 0x8401cf1cu;
    const size_t i = rel / 8u;
    assert(i < COUNT(table));
    if (width == 4u) {
        assert(rel % 8u == 0u);
        if (changing && i == 2u) {
            /* After the first match, move ID 4 to a later row. */
            table[1].successor = 6u;
            table[3].successor = 4u;
        }
        return table[i].offset;
    }
    assert(width == 2u && rel % 8u == 4u);
    if (changing && i == 4u)
        table[4].offset = 0xfffffff0u;  /* H4 must precede W4. */
    return table[i].successor;
}

uint32_t w19_call(uint32_t address, unsigned argc, uint32_t fmt,
                   uint32_t wifi_case, uint32_t subcase, uint32_t unused)
{
    expect_access(address, 0u);
    assert(argc == 3u);
    assert(fmt == 0x8401d060u && wifi_case == 1u && subcase == requested);
    (void)unused;
    return 0xfeedbeefu;  /* Must not become the lookup's return. */
}

int main(void)
{
    static const struct test_case {
        uint32_t base, wifi_case, subcase, want;
        int change;
        enum event events[8];  /* Zero-filled tail is END. */
    } cases[] = {
        /* Caller selectors land at rows 4 and 2, not at their ID indices. */
        {0x10001000u, 1u, 3u, 0x10001333u, 0, {H1, H2, H3, H4, W4}},
        {0x90002000u, 1u, 4u, 0x90002444u, 0, {H1, H2, W2, H3, H4}},
        /* Seeded IDs; the second match produces zero without a log. */
        {0u, 1u, 1u, 0x111u, 0, {W0, H1, H2, H3, H4}},
        {0xfffffddeu, 1u, 2u, 0u, 0, {H1, W1, H2, H3, H4}},
        {0x1000u, 1u, 0x8003u, 0x1555u, 0, {H1, H2, H3, W3, H4}},
        /* Missing ID, wrong-row decoy, terminator, and full-width mismatch. */
        {0x1000u, 1u, 5u, 0u, 0, {H1, H2, H3, H4, DIAG}},
        {0x1000u, 1u, 9u, 0u, 0, {H1, H2, H3, H4, DIAG}},
        {0x1000u, 1u, 0xffffu, 0u, 0, {H1, H2, H3, H4, DIAG}},
        {0x1000u, 1u, 0xffff8003u, 0u, 0, {H1, H2, H3, H4, DIAG}},
        {0x1000u, 0u, 3u, 0u, 0, {END}},
        {0x1000u, 2u, 4u, 0u, 0, {END}},
        {0x1000u, 0x10001u, 3u, 0u, 0, {END}},
        /* W2 changes H3; H4 changes W4; the final match wins. */
        {0x30u, 1u, 4u, 0x20u, 1, {H1, H2, W2, H3, H4, W4}},
    };

    for (size_t i = 0; i < COUNT(cases); ++i) {
        const struct test_case *tc = &cases[i];
        for (size_t j = 0; j < COUNT(initial); ++j)
            table[j] = initial[j];
        trace = tc->events;
        requested = tc->subcase;
        changing = tc->change;
        const uint32_t got = w19_ring_lookup(tc->base, tc->wifi_case, tc->subcase);
        assert(got == tc->want);
        assert(*trace == END);
    }
    return 0;
}
