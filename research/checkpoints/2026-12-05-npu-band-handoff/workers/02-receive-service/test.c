#include "routine.h"
#include "w19.h"

#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

/* Only the bus and callees are modeled. Calls return normally to the C
 * service; the test never creates links, completions, or permission. */
#define MODEL_GP          0x3e908000u
#define POOL_BASE         0x10000000u
#define POOL_BASE_PTR     0x3e902ab8u
#define NO_ID_TOTAL       0x3e9046d4u
#define EMPTY_DIAG_FLAG   0x3e904640u
#define POP               0x84004c16u
#define HANDOFF           0x8400f1eau
#define PUBLISH           0x8400f1b4u
#define DIAG              0x8400bad6u
#define FIRST_FREE_ID     2048u
#define FIRST_OLD_ID      100u
#define SEEN_INITIAL      19u
#define DROP_INITIAL      23u
#define TOTAL_INITIAL     31u
#define OTHER_HEAD        313u
#define LEN(a) (sizeof(a) / sizeof((a)[0]))

struct cell { uint32_t address, value; };
static struct cell words[1024];
static size_t nwords;

static void seed(uint32_t address, uint32_t value)
{
    assert(nwords < LEN(words));
    words[nwords++] = (struct cell){address, value};
}

static uint32_t *word_at(uint32_t address)
{
    for (size_t i = 0; i < nwords; ++i)
        if (words[i].address == address)
            return &words[i].value;
    fputs("unexpected unmapped guest word\n", stderr);
    abort();
}

enum op { GET_GP, READ, WRITE, CALL, BAND_CALL };
struct step { enum op op; uint32_t v[5]; };
#define STEP(op, address, x, y, z, t) \
    ((struct step){(op), {(address), (x), (y), (z), (t)}})
static struct step plan[2048];
static size_t planned, observed;
static const char *case_name;
static unsigned case_ring;

static void expect(struct step s)
{
    assert(planned < LEN(plan));
    plan[planned++] = s;
}

static void observe(struct step s)
{
    const size_t i = observed++;
    if (i < planned && s.op == plan[i].op) {
        size_t j = 0;
        while (j < LEN(s.v) && s.v[j] == plan[i].v[j])
            ++j;
        if (j == LEN(s.v))
            return;
    }
    fprintf(stderr, "%s RX%u: unexpected op %d at step %zu\n",
            case_name, case_ring, (int)s.op, i);
    abort();
}

static void expect_read(uint32_t a) { expect(STEP(READ, a, 0, 0, 0, 0)); }
static void expect_write(uint32_t a, uint32_t v) { expect(STEP(WRITE, a, v, 0, 0, 0)); }
static void expect_call(uint32_t f, unsigned n, uint32_t a0, uint32_t a1)
{
    expect(STEP(CALL, f, n, a0, a1, 0));
}

static unsigned free_ids, popped;
static unsigned tx_cursor[2], tx_published[2];
static uint8_t last_band;

uint32_t w23_host_gp(void)
{
    observe(STEP(GET_GP, MODEL_GP, 0, 0, 0, 0));
    return MODEL_GP;
}

uint32_t w19_read(uint32_t address, unsigned width)
{
    assert(width == 4);
    observe(STEP(READ, address, 0, 0, 0, 0));
    return *word_at(address);
}

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    assert(width == 4);
    observe(STEP(WRITE, address, value, 0, 0, 0));
    *word_at(address) = value;
}

uint32_t w19_call(uint32_t address, unsigned argc, uint32_t a0, uint32_t a1,
                  uint32_t a2, uint32_t a3)
{
    assert(a2 == 0 && a3 == 0);
    observe(STEP(CALL, address, argc, a0, a1, 0));
    switch (address) {
    case POP:
        return popped == free_ids ? UINT32_MAX : FIRST_FREE_ID + popped++;
    case PUBLISH:
        assert(a0 < 2u);
        tx_published[a0] = tx_cursor[a0]; /* f1b4 does not use a1. */
        return 0;
    case DIAG:
        return 0;
    default:
        abort();
    }
}

uint32_t w23_host_band_handoff(uint32_t old_buffer, uint32_t length,
                              int32_t old_id, uint32_t metadata_addr,
                              uint8_t *band_out)
{
    observe(STEP(BAND_CALL, HANDOFF, old_buffer, length, (uint32_t)old_id,
                 metadata_addr));
    assert(band_out != NULL && *band_out == last_band);
    const uint8_t band = (uint8_t)((*word_at(metadata_addr) >> 25) & 1u);
    *band_out = last_band = band;
    ++tx_cursor[band]; /* A new slot is available in every hosted handoff. */
    return 0;
}

static uint32_t wrap(uint32_t n) { return n & 0x3ffu; }
static uint32_t cursor_slot(unsigned r) { return MODEL_GP + 0x3d4u + 4u * r; }
static uint32_t base_slot(unsigned r) { return 0x3e901f28u + 4u * r; }
static uint32_t rx_base(unsigned r) { return 0x32000000u + 0x8000u * r; }
static uint32_t stats_slot(unsigned r) { return r == 0 ? 0x3e901f04u : 0x3e901f18u; }
static uint32_t stats(unsigned r) { return 0x33000000u + 0x1000u * r; }
static uint32_t rx_index(unsigned r) { return 0x1fb50908u + 0x10u * r; }
static uint32_t desc(unsigned r, uint32_t n) { return rx_base(r) + 32u * wrap(n); }
static uint32_t buffer_word(uint32_t id) { return 0x80000000u | (POOL_BASE + 2048u * id); }
static uint32_t input_len(unsigned i) { return 96u + i; }

struct schedule {
    const char *name;
    uint32_t start, budget;
    unsigned ready, free, consumed;
    bool probes_unready;
    uint32_t diagnostic;
};

static void check_case(unsigned ring, unsigned band, const struct schedule *s)
{
    case_name = s->name;
    case_ring = ring;
    nwords = planned = observed = 0;
    free_ids = s->free;
    popped = last_band = 0;
    tx_cursor[0] = tx_cursor[1] = tx_published[0] = tx_published[1] = 0;
    seed(POOL_BASE_PTR, POOL_BASE);
    seed(NO_ID_TOTAL, TOTAL_INITIAL);
    seed(EMPTY_DIAG_FLAG, s->diagnostic);
    for (unsigned r = 0; r < 2; ++r) {
        const uint32_t head = r == ring ? s->start : OTHER_HEAD;
        seed(cursor_slot(r), head);
        seed(rx_index(r), wrap(head - 1u));
        seed(base_slot(r), rx_base(r));
        seed(stats_slot(r), stats(r));
        seed(stats(r) + 0x104u, SEEN_INITIAL);
        seed(stats(r) + 0x54u, DROP_INITIAL);
    }
    const uint32_t tag = (band << 25) | (3u << 14);
    for (unsigned i = 0; i <= s->ready; ++i) {
        const uint32_t d = desc(ring, s->start + i);
        seed(d + 4u, i < s->ready ? 0x80000000u | input_len(i) : 0x800u);
        seed(d + 8u, buffer_word(FIRST_OLD_ID + i));
        seed(d + 0x10u, tag);
        seed(d + 0x18u, 0x21000000u);
    }

    /* Each schedule supplies its expected consumed prefix explicitly. No
     * timing or hardware polling is needed to compare the ordered effects. */
    const unsigned n = s->consumed;
    const unsigned sent = n < s->free ? n : s->free;
    const unsigned missed = n - sent;
    const uint32_t next = wrap(s->start + n);
    assert(n <= s->ready && missed <= 1u);
    expect(STEP(GET_GP, MODEL_GP, 0, 0, 0, 0));
    expect_read(cursor_slot(ring));
    expect_read(base_slot(ring));
    for (unsigned i = 0; i < n; ++i) {
        const uint32_t d = desc(ring, s->start + i);
        expect_read(d + 4u);
        expect_read(stats_slot(ring));
        expect_read(stats(ring) + 0x104u);
        expect_write(stats(ring) + 0x104u, SEEN_INITIAL + i + 1u);
        expect_read(POOL_BASE_PTR);
        expect_read(d + 8u);
        expect_call(POP, 0, 0, 0);
        if (i < sent) {
            expect_read(POOL_BASE_PTR);
            expect_write(d + 8u, buffer_word(FIRST_FREE_ID + i));
        } else {
            expect_read(stats_slot(ring));
            expect_read(NO_ID_TOTAL);
            expect_read(stats(ring) + 0x54u);
            expect_write(stats(ring) + 0x54u, DROP_INITIAL + 1u);
            expect_write(NO_ID_TOTAL, TOTAL_INITIAL + 1u);
        }
        expect_write(d + 4u, 0x800u);
        if (i < sent)
            expect(STEP(BAND_CALL, HANDOFF, buffer_word(FIRST_OLD_ID + i),
                        input_len(i), FIRST_OLD_ID + i, d + 0x10u));
        if ((i + 1u) % 8u == 0u) {
            expect_write(rx_index(ring), wrap(s->start + i));
            expect_call(PUBLISH, 2, band, i < sent ? 8u : 7u);
        }
    }
    if (s->probes_unready) {
        expect_read(desc(ring, next) + 4u);
        expect_read(EMPTY_DIAG_FLAG);
        if (s->diagnostic == 1u)
            expect_call(DIAG, 1, 0x96u, 0);
    }
    const unsigned tail = n % 8u;
    if (tail != 0u) {
        expect_write(rx_index(ring), wrap(next - 1u));
        if (tail > missed)
            expect_call(PUBLISH, 2, band, tail - missed);
    }
    expect_write(cursor_slot(ring), next);

    const uint32_t returned = w23_rx_service(ring, s->budget);
    assert(returned == (n != 0u ? 1u : 0u));
    assert(observed == planned);
    assert(popped == sent);
    assert(tx_cursor[band] == sent && tx_published[band] == sent);
    assert(tx_cursor[band ^ 1u] == 0 && tx_published[band ^ 1u] == 0);
    assert(*word_at(cursor_slot(ring)) == next);
    assert(*word_at(rx_index(ring)) == wrap(next - 1u));
    assert(*word_at(stats(ring) + 0x104u) == SEEN_INITIAL + n);
    assert(*word_at(stats(ring) + 0x54u) == DROP_INITIAL + missed);
    assert(*word_at(NO_ID_TOTAL) == TOTAL_INITIAL + missed);
    const unsigned other = ring ^ 1u;
    assert(*word_at(cursor_slot(other)) == OTHER_HEAD);
    assert(*word_at(rx_index(other)) == OTHER_HEAD - 1u);
    assert(*word_at(stats(other) + 0x104u) == SEEN_INITIAL);
    assert(*word_at(stats(other) + 0x54u) == DROP_INITIAL);
    for (unsigned i = 0; i <= s->ready; ++i) {
        const uint32_t d = desc(ring, s->start + i);
        const uint32_t status = i >= n && i < s->ready ? 0x80000000u | input_len(i) : 0x800u;
        assert(*word_at(d + 4u) == status);
        assert(*word_at(d + 8u) == buffer_word(i < sent ? FIRST_FREE_ID + i : FIRST_OLD_ID + i));
        assert(*word_at(d + 0x10u) == tag);
        assert(*word_at(d + 0x18u) == 0x21000000u);
    }
}

int main(void)
{
    static const struct schedule cases[] = {
        /* Name                         head   budget       ready IDs  used probe  diag */
        {"no input",                      17,  128,             0,   1,   0, true,  0},
        {"no input, diagnostic",          17,  128,             0,   1,   0, true,  1},
        {"empty pool, wrap",            1023,   10,             2,   0,   1, false, 1},
        {"partial budget, wrap",        1022,    2,             3,   3,   2, false, 1},
        {"exact batch",                 1016,    8,             9,   9,   8, false, 0},
        {"batch then tail, unready",    1020,  128,            11,  12,  11, true,  1},
        {"empty pool in tail",          1021,   10,             4,   2,   3, false, 0},
        {"empty pool at eight",         1016,  128,             9,   7,   8, false, 0},
        {"empty pool after eight",      1016,  128,            10,   8,   9, false, 0},
        {"capped budget",                996,  UINT32_MAX,    129, 129, 128, false, 1},
        {"zero budget, finite input",    100,    0,             3,   4,   3, true,  2},
    };
    const struct schedule independent_band = {
        "metadata band differs from RX ring", 7, 9, 9, 9, 9, false, 0
    };
    for (unsigned ring = 0; ring < 2; ++ring) {
        for (size_t i = 0; i < LEN(cases); ++i)
            check_case(ring, ring, &cases[i]);
        check_case(ring, ring ^ 1u, &independent_band);
    }
    puts("w23_rx_service hosted schedules passed");
    return 0;
}
