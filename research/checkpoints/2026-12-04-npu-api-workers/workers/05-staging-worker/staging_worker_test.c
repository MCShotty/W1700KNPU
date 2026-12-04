/* Hosted table-driven tests; no emulator, device, production state or DMA.
 * cc -std=c11 -O2 -Wall -Wextra -Werror staging_worker.c staging_worker_test.c -o stage_test
 * ./stage_test
 * riscv32-unknown-elf-gcc -std=c11 -Os -ffreestanding -march=rv32imc -mabi=ilp32 -c staging_worker.c
 *
 * The RX0 stub models only the boundary seen in s2/s5: busy pulses the
 * cursor (previous, original), success publishes one owner and advances.
 * The wrapped pair and argument fields follow s3; other schedules exercise
 * branches decoded from s1. These are not hardware or writer-fence tests.
 */
#ifdef NDEBUG
#error "These tests require assertions"
#endif
#include <assert.h>
#include <stdio.h>
#define W1700K_STAGE_DECL_ONLY
#include "staging_worker.c"

typedef struct w1700k_stage_record Record;
enum { RX_N = 512, PARTS = 3, ST_WORDS = 0xc4 / 4 };
#define ST(byte) ((byte) / 4u)
#define SCAN(probes, owned) [ST(0x9c)] = (probes), [ST(0xa0)] = (owned)
#define GOOD(probes, owned) SCAN(probes, owned), [ST(0xa4)] = 1, [ST(0xa8)] = 1
#define WRITES(...) .rx = {__VA_ARGS__}, .nrx = sizeof((const uint16_t[]){__VA_ARGS__}) / sizeof(uint16_t)

struct trial {
    const char *name;
    enum w1700k_stage_status status;
    uint16_t budget;
    uint8_t wrap, flags[PARTS], reveal, lower_budget;
    uint8_t retired, delivered;       /* delivered is a bitmask of parts */
    const char *events;               /* A..C: busy, a..c: success, !: retry delay, 0..2: release */
    unsigned gaps, nrx;
    uint16_t rx[8];
    uint32_t add[ST_WORDS];
};

static const struct trial trials[] = {
    {.name="empty", .status=W1700K_STAGE_EMPTY, .flags={0x26}, .events="",
     .add={[ST(0x98)]=1}},
    {.name="first", .status=W1700K_STAGE_VALID, .flags={0x27}, .events="a0",
     .retired=1, .delivered=1, WRITES(38), .add={GOOD(1,1)}},
    {.name="immediate retry, wrap", .status=W1700K_STAGE_VALID, .wrap=1,
     .budget=1, .flags={0x27}, .events="Aa0", .retired=1, .delivered=1,
     WRITES(510,511,0), .add={GOOD(1,1), [ST(0x88)]=1}},
    {.name="retry after a delay", .status=W1700K_STAGE_VALID, .budget=2,
     .flags={0x27}, .events="AA!a0", .retired=1, .delivered=1,
     WRITES(36,37,36,37,38), .add={GOOD(1,1), [ST(0x88)]=1}},
    {.name="exhaust sampled budget", .status=W1700K_STAGE_VALID, .budget=2,
     .lower_budget=1, .flags={0x27}, .events="AA!A!0", .retired=1,
     WRITES(36,37,36,37,36,37), .add={GOOD(1,1), [ST(0x88)]=1}},
    {.name="no retry budget", .status=W1700K_STAGE_VALID, .flags={0x27},
     .events="A0", .retired=1, WRITES(36,37), .add={GOOD(1,1), [ST(0x88)]=1}},
    {.name="native pair wraps; next packet stays owned", .status=W1700K_STAGE_VALID,
     .wrap=1, .flags={0x45,0x4b,0x27}, .events="a0b1", .retired=2, .delivered=3,
     WRITES(0,1), .add={GOOD(2,2)}},
    {.name="publish first, exhaust second with fresh budget", .status=W1700K_STAGE_VALID,
     .wrap=1, .budget=1, .flags={0x45,0x4b}, .events="Aa0BB!1", .retired=2,
     .delivered=1, WRITES(510,511,0,511,0,511,0), .add={GOOD(2,2), [ST(0x88)]=2}},
    {.name="drop first, still publish second", .status=W1700K_STAGE_VALID,
     .flags={0x45,0x4b}, .events="A0b1", .retired=2, .delivered=2,
     WRITES(36,37,38), .add={GOOD(2,2), [ST(0x88)]=1}},
    {.name="posted during gather", .status=W1700K_STAGE_VALID, .budget=1,
     .flags={0x45,0x4a}, .reveal=2, .gaps=1, .events="a0b1", .retired=2,
     .delivered=3, WRITES(38,39), .add={GOOD(3,2)}},
    {.name="posts during final delay but not re-probed", .status=W1700K_STAGE_GATHER_TIMEOUT,
     .flags={0x45,0x4a}, .reveal=2, .gaps=1, .events="0", .retired=1,
     .add={SCAN(2,1), [ST(0xb8)]=1}},
    {.name="cumulative misses across slots", .status=W1700K_STAGE_GATHER_TIMEOUT,
     .wrap=1, .budget=1, .flags={0x65,0x68,0x6e}, .reveal=2, .gaps=2,
     .events="01", .retired=2, .add={SCAN(4,2), [ST(0xb8)]=1}},
    {.name="last count differs from ordinal", .status=W1700K_STAGE_BAD_LAST,
     .flags={0x2b}, .events="0", .retired=1, .add={SCAN(1,1), [ST(0xa8)]=1, [ST(0xac)]=1}},
    {.name="last count differs from number seen", .status=W1700K_STAGE_BAD_LAST,
     .flags={0x4b}, .events="0", .retired=1, .add={SCAN(1,1), [ST(0xa8)]=1, [ST(0xb0)]=1}},
    {.name="both last mismatches", .status=W1700K_STAGE_BAD_LAST, .flags={0x45,0x6b},
     .events="01", .retired=2, .add={SCAN(2,2), [ST(0xa8)]=1, [ST(0xac)]=1, [ST(0xb0)]=1}},
    {.name="nonlast limit excludes offending entry", .status=W1700K_STAGE_NONLAST_LIMIT,
     .flags={0x45,0x49}, .events="0", .retired=1, .add={SCAN(2,2), [ST(0xb4)]=1}},
    {.name="nonlast limit with no accepted prefix", .status=W1700K_STAGE_NONLAST_LIMIT,
     .flags={0x25}, .events="", .add={SCAN(1,1), [ST(0xb4)]=1}},
    {.name="bounded at native gather-counter rollover", .status=W1700K_STAGE_GATHER_WRAP,
     .budget=UINT16_MAX, .flags={0x45,0x4a}, .events="", .gaps=UINT16_MAX, .add={SCAN(65537,1)}}
};

static struct fixture {
    const struct trial *t;
    const char *events;
    Record fifo[W1700K_STAGE_SLOTS];
    uint16_t stage_start, cursor, budget, rx_start, head;
    uint32_t pool_base, stats[ST_WORDS];
    uint8_t owners[RX_N];             /* zero or identity of the published part + 1 */
    unsigned gaps, releases, successes, writes, meta_pending;
} f;

static unsigned stage_slot(unsigned k) { return (f.stage_start + k) % W1700K_STAGE_SLOTS; }
static uint32_t source_id(unsigned k) { return ((const uint32_t[]){7,13,21})[k]; }
static unsigned count(unsigned k) { return f.t->flags[k] >> 5; }
static uint16_t total(unsigned k) { return count(k) <= 1 ? 96 : 1800; }
static uint16_t seg(unsigned k)
{
    if (count(k) <= 1) return 71;
    if (count(k) == 3) return 600;
    return k == 0 ? 984 : 816;
}
static uint32_t metadata(unsigned k)
{
    if (total(k) == 96) return 0x12345678u;
    return k == 0 ? (1800u << 3) | 1u : 0x00140006u + k;
}
static uint32_t seed(unsigned word) { return word == ST(0x9c) ? UINT32_MAX : 0x13579bdfu + word; }
static uint32_t delta(unsigned word) { return f.stats[word] - seed(word); }

static void untouched(const Record *r)
{
    assert(r->untouched[0] == 'x' && r->untouched[1] == 'y' && r->untouched[2] == 'z');
}
static void cleared(const Record *r)
{
    assert(r->source_id == UINT32_MAX && r->length.word == 0 && r->flags == 0);
    untouched(r);
}
static const Record *live(unsigned k)
{
    const Record *r = &f.fifo[stage_slot(k)];
    const unsigned ready = f.t->reveal == k+1u && f.gaps != 0;
    assert(r->source_id == source_id(k) && r->length.half.total == total(k) &&
           r->length.half.segment == seg(k) && r->flags == (f.t->flags[k] | ready));
    untouched(r);
    return r;
}
static void mid_iteration(void)
{
    assert(f.cursor == f.stage_start);
    assert(delta(ST(0xc0)) == f.releases && delta(ST(0xbc)) == f.successes);
    for (unsigned k = 0; k < f.releases; ++k)
        cleared(&f.fifo[stage_slot(k)]);
}
static char event(void)
{
    assert(*f.events != '\0');
    return *f.events++;
}
static unsigned attempt_part(char e)
{
    if (e >= 'A' && e <= 'C') return (unsigned)(e - 'A');
    assert(e >= 'a' && e <= 'c');
    return (unsigned)(e - 'a');
}

static uint32_t read_metadata(void *ctx, uint32_t address)
{
    const unsigned k = attempt_part(*f.events);
    assert(ctx == &f && f.meta_pending == 0 && k == f.releases);
    mid_iteration();
    assert((live(k)->flags & 1u) && address == 0x47400000u + 2048u*source_id(k));
    f.meta_pending = k+1u;
    return metadata(k);
}
static void rx_index(uint16_t v)
{
    assert(f.writes < f.t->nrx && v == f.t->rx[f.writes]);
    ++f.writes;
    f.head = v;
}
static int32_t submit_rx0(uint32_t source, uint32_t length, uint32_t group, uint32_t flow,
                          uint32_t reason, uint32_t fragments, uint32_t segment,
                          uint32_t last, uint32_t meta)
{
    const char e = event();
    const unsigned k = attempt_part(e);
    mid_iteration();
    assert(k == f.releases && f.meta_pending == k+1u);
    assert(delta(ST(0xa4)) == 1 && delta(ST(0xa8)) == 1);
    f.meta_pending = 0;
    assert(source == 0x87400080u + 2048u*source_id(k) && length == total(k));
    assert(group == 0 && flow == 0 && reason == 0);
    assert(fragments == (uint32_t)(f.t->flags[k] / 4) && segment == seg(k));
    assert(last == (uint32_t)((f.t->flags[k] / 2) % 2) && meta == metadata(k));
    const uint16_t head = f.head;
    assert(f.owners[head] == 0);
    if (e >= 'A' && e <= 'C') {
        rx_index((head + RX_N - 1u) % RX_N);
        rx_index(head);
        return -1;
    }
    f.owners[head] = (uint8_t)(k+1u);
    rx_index((head + 1u) % RX_N);
    ++f.successes;
    return 0;
}
static void release_id(uint32_t id)
{
    const unsigned k = f.releases;
    assert(k < PARTS && k < f.t->retired && f.meta_pending == 0);
    mid_iteration();
    assert(event() == '0' + (int)k && id == source_id(k) && (live(k)->flags & 1u));
    ++f.releases;
}
static void delay(void *ctx, uint32_t ticks)
{
    assert(ctx == &f && f.meta_pending == 0);
    mid_iteration();
    if (ticks == 10000u) {
        assert(f.writes == 0 && f.releases == 0 && f.gaps < f.t->gaps);
        if (++f.gaps == 1 && f.t->reveal)
            f.fifo[stage_slot(f.t->reveal - 1u)].flags |= 1u;
    } else {
        assert(ticks == 8000u && event() == '!');
        if (f.t->lower_budget) f.budget = 0;    /* must not change the in-flight retry count */
    }
}

static void run(const struct trial *t)
{
    f = (struct fixture){0};
    f.t = t;
    f.events = t->events;
    f.cursor = f.stage_start = t->wrap ? 127 : 17;
    f.head = f.rx_start = t->wrap ? 511 : 37;
    f.budget = t->budget;
    f.pool_base = 0xc7400000u;
    for (unsigned i = 0; i < ST_WORDS; ++i) f.stats[i] = seed(i);
    for (unsigned i = 0; i < W1700K_STAGE_SLOTS; ++i)
        f.fifo[i] = (Record){.source_id=UINT32_MAX, .length={.word=0}, .untouched={'x','y','z'}};
    for (unsigned k = 0; k < PARTS; ++k)
        if (t->flags[k])
            f.fifo[stage_slot(k)] = (Record){.source_id=source_id(k),
                .length={.half={total(k),seg(k)}}, .flags=t->flags[k], .untouched={'x','y','z'}};

    const struct w1700k_stage stage = {
        .fifo=f.fifo, .consumer=&f.cursor, .budget=&f.budget, .pool_base=&f.pool_base,
        .stats=f.stats, .submit_rx0=submit_rx0, .release_id=release_id,
        .read_metadata=read_metadata, .delay=delay, .ctx=&f
    };
    assert(w1700k_stage_once(&stage) == t->status);
    assert(*f.events == '\0' && f.meta_pending == 0 && f.releases == t->retired &&
           f.gaps == t->gaps && f.writes == t->nrx && f.cursor == stage_slot(t->retired));
    for (unsigned k = 0; k < W1700K_STAGE_SLOTS; ++k)
        if (k < t->retired || k >= PARTS || !t->flags[k]) cleared(&f.fifo[stage_slot(k)]);
        else (void)live(k);

    uint8_t want_owner[RX_N] = {0};
    unsigned head = f.rx_start, published = 0;
    for (unsigned k = 0; k < PARTS; ++k)
        if (t->delivered & (1u << k)) {
            want_owner[head] = (uint8_t)(k+1u);
            head = (head+1u) % RX_N;
            ++published;
        }
    assert(f.head == head && f.successes == published);
    for (unsigned i = 0; i < RX_N; ++i) assert(f.owners[i] == want_owner[i]);
    for (unsigned i = 0; i < ST_WORDS; ++i)
        assert(delta(i) == t->add[i] + (i == ST(0xbc) ? published : i == ST(0xc0) ? t->retired : 0));
}

int main(void)
{
    for (unsigned i = 0; i < sizeof(trials)/sizeof(trials[0]); ++i) {
        fprintf(stderr, "%s\n", trials[i].name);
        run(&trials[i]);
    }
    return 0;
}
