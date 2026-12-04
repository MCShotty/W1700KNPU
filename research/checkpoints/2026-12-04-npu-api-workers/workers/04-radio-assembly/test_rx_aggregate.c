/* Hosted functional reference tests. The implementation itself is freestanding. */
#include "rx_aggregate.h"

#include <stdio.h>
#include <stdlib.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); \
    exit(EXIT_FAILURE); \
} } while (0)

enum { BLOCKS = 3, SLOTS = 5, SOURCES = 10 };
static const uint32_t raw_block[BLOCKS] = {0x47400180u, 0x87401280u, 0x47400780u};
static const uint32_t cached_block[BLOCKS] = {0x47400180u, 0x47401280u, 0x47400780u};
static const uint32_t desc_block[BLOCKS] = {0x87400180u, 0x87401280u, 0x87400780u};
static const uint16_t token[BLOCKS] = {3u, 37u, 15u};
static const uint32_t slot_off[SLOTS] = {0u, 0x18u, 0x30u, 0x48u, 0x60u};
static const uint16_t source_id[SOURCES] = {7u, 13u, 5u, 29u, 4u, 23u, 11u, 9u, 19u, 27u};
static const uint32_t length[SOURCES] = {984u, 816u, 157u, 289u, 331u, 403u, 509u, 71u, 133u, 256u};
static const uint32_t totals[7] = {984u, 1800u, 1957u, 2246u, 2577u, 2980u, 3489u};
static const uint32_t flag_rows[7][7] = {
    {0x02u},
    {0x44u, 0x4au},
    {0x64u, 0x68u, 0x6eu},
    {0x84u, 0x88u, 0x8cu, 0x92u},
    {0xa4u, 0xa8u, 0xacu, 0xb0u, 0xb6u},
    {0xc4u, 0xc8u, 0xccu, 0xd0u, 0xd4u, 0xdau},
    {0xe4u, 0xe8u, 0xecu, 0xf0u, 0xf4u, 0xf8u, 0xfeu}
};
static const struct rxagg_config base_cfg = {0x87000000u, 0x47400000u, 0u};

enum event_kind {
    EV_STATUS, EV_DISCARD, EV_D4, EV_DC, EV_ID, EV_LINK,
    EV_META_READ, EV_META_WRITE, EV_CALL, EV_FREE, EV_BLOCK, EV_DIVERT
};
enum owner { CALLER, FIFO, RETURNED, ALTERNATE };
struct event { enum event_kind kind; uint32_t a[7]; };
struct image_desc { uint32_t d4, dc; uint16_t id; unsigned present; };
struct fixture {
    struct image_desc d[BLOCKS][SLOTS];
    uint32_t link[BLOCKS];
    uint32_t meta[SOURCES];
    enum owner owner[SOURCES];
    unsigned busy_mask;
    struct event events[256];
    unsigned used;
};

static struct event *record(struct fixture *f, enum event_kind k, uint32_t a, uint32_t b)
{
    struct event *e;
    CHECK(f->used < sizeof f->events / sizeof f->events[0]);
    e = &f->events[f->used++];
    *e = (struct event){k, {a, b, 0u, 0u, 0u, 0u, 0u}};
    return e;
}

static uint32_t meta_address(unsigned ix)
{
    return 0x47000000u + 2048u * source_id[ix];
}

static unsigned source_index(uint32_t id)
{
    unsigned i;
    for (i = 0; i < SOURCES; ++i)
        if (source_id[i] == id)
            return i;
    CHECK(0 && "unexpected source ID");
    return 0u;
}

static uint32_t read32(void *p, uint32_t addr)
{
    struct fixture *f = p;
    unsigned b, s;
    for (b = 0; b < BLOCKS; ++b) {
        if (addr == cached_block[b] + 0x7cu) {
            record(f, EV_STATUS, addr, 0u);
            return 0u;
        }
        if (addr == cached_block[b] + 0x78u) {
            record(f, EV_LINK, addr, f->link[b]);
            return f->link[b];
        }
        for (s = 0; s < SLOTS; ++s) {
            const struct image_desc *d = &f->d[b][s];
            const uint32_t base = desc_block[b] + slot_off[s];
            if (d->present && addr == base + 4u) {
                record(f, EV_D4, addr, d->d4);
                return d->d4;
            }
            if (d->present && addr == base + 0xcu) {
                record(f, EV_DC, addr, d->dc);
                return d->dc;
            }
        }
    }
    for (s = 0; s < SOURCES; ++s) {
        if (addr == meta_address(s)) {
            CHECK(f->owner[s] == CALLER);
            record(f, EV_META_READ, addr, f->meta[s]);
            return f->meta[s];
        }
    }
    CHECK(0 && "unexpected word read");
    return 0u;
}

static uint16_t read16(void *p, uint32_t addr)
{
    struct fixture *f = p;
    unsigned b, s;
    for (b = 0; b < BLOCKS; ++b) {
        for (s = 0; s < SLOTS; ++s) {
            const struct image_desc *d = &f->d[b][s];
            if (d->present && addr == desc_block[b] + slot_off[s] + 0x10u) {
                record(f, EV_ID, addr, d->id);
                return d->id;
            }
        }
    }
    CHECK(0 && "unexpected halfword read");
    return 0u;
}

static void write32(void *p, uint32_t addr, uint32_t value)
{
    struct fixture *f = p;
    unsigned i;
    for (i = 0; i < SOURCES; ++i) {
        if (addr == meta_address(i)) {
            CHECK(f->owner[i] == CALLER);
            f->meta[i] = value;
            record(f, EV_META_WRITE, addr, value);
            return;
        }
    }
    CHECK(0 && "write outside source metadata");
}

static void discard_l1(void *p, uint32_t addr)
{
    record(p, EV_DISCARD, addr, 0u);
}

static uint32_t enqueue(void *p, uint32_t id, uint32_t total,
                        uint32_t flow, uint32_t reason, uint32_t group,
                        uint32_t flags, uint32_t segment)
{
    struct fixture *f = p;
    const unsigned i = source_index(id);
    struct event *e = record(f, EV_CALL, id, total);
    e->a[2] = flow;
    e->a[3] = reason;
    e->a[4] = group;
    e->a[5] = flags;
    e->a[6] = segment;
    CHECK(f->owner[i] == CALLER);
    if (f->busy_mask & (1u << i))
        return 1u;
    f->owner[i] = FIFO;
    return 0u;
}

static void return_source(void *p, uint16_t id)
{
    struct fixture *f = p;
    const unsigned i = source_index(id);
    CHECK(f->owner[i] == CALLER);
    f->owner[i] = RETURNED;
    record(f, EV_FREE, id, 0u);
}

static void recycle_block(void *p, uint32_t raw, uint16_t index)
{
    record(p, EV_BLOCK, raw, index);
}

static void divert_single(void *p, uint16_t id, uint32_t metadata)
{
    struct fixture *f = p;
    const unsigned i = source_index(id);
    CHECK(f->owner[i] == CALLER && f->meta[i] == metadata);
    f->owner[i] = ALTERNATE;
    record(f, EV_DIVERT, id, metadata);
}

static struct rxagg_ops make_ops(struct fixture *f)
{
    const struct rxagg_ops ops = {
        .ctx = f, .read32 = read32, .read16 = read16, .write32 = write32,
        .discard_l1 = discard_l1, .enqueue = enqueue, .return_source = return_source,
        .recycle_block = recycle_block, .divert_single = divert_single
    };
    unsigned i;
    for (i = 0; i < SOURCES; ++i)
        f->meta[i] = 0x00140006u + i;
    return ops;
}

static void place(struct fixture *f, unsigned b, unsigned s, unsigned i,
                  int more, unsigned mode, uint32_t tag, int qualifier)
{
    struct image_desc *d = &f->d[b][s];
    d->d4 = (length[i] << 16) | ((uint32_t)mode << 14) | (tag << 4) |
            (more ? 0u : 0x40000000u);
    d->dc = qualifier ? 0x02000000u : 0u;
    d->id = source_id[i];
    d->present = 1u;
}

static const struct event *expect_event(const struct fixture *f, unsigned *at,
                                        enum event_kind k)
{
    const struct event *e;
    CHECK(*at < f->used);
    e = &f->events[(*at)++];
    CHECK(e->kind == k);
    return e;
}

static void expect_pair(const struct fixture *f, unsigned *at, enum event_kind k,
                        uint32_t a, uint32_t b)
{
    const struct event *e = expect_event(f, at, k);
    CHECK(e->a[0] == a && e->a[1] == b);
}

static void expect_descriptor(const struct fixture *f, unsigned *at,
                              unsigned b, unsigned s, unsigned i)
{
    const uint32_t a = desc_block[b] + slot_off[s];
    if (s == 0u) {
        expect_pair(f, at, EV_STATUS, cached_block[b] + 0x7cu, 0u);
        expect_pair(f, at, EV_DISCARD, desc_block[b], 0u);
    } else if (s == 2u) {
        expect_pair(f, at, EV_DISCARD, desc_block[b] + 0x48u, 0u);
    }
    expect_pair(f, at, EV_D4, a + 4u, f->d[b][s].d4);
    expect_pair(f, at, EV_DC, a + 0xcu, f->d[b][s].dc);
    expect_pair(f, at, EV_ID, a + 0x10u, source_id[i]);
}

static void expect_calls(const struct fixture *f, unsigned *at,
                         unsigned first, unsigned count, uint32_t total)
{
    unsigned j;
    for (j = 0; j < count; ++j) {
        const unsigned ix = first + j;
        const struct event *e = expect_event(f, at, EV_CALL);
        CHECK(e->a[0] == source_id[ix] && e->a[1] == total);
        CHECK(e->a[2] == 0u && e->a[3] == 0u && e->a[4] == 1u);
        CHECK(e->a[5] == flag_rows[count - 1u][j] && e->a[6] == length[ix]);
        if (f->busy_mask & (1u << ix)) {
            expect_pair(f, at, EV_FREE, source_id[ix], 0u);
            CHECK(f->owner[ix] == RETURNED);
        } else {
            CHECK(f->owner[ix] == FIFO);
        }
    }
}

static void expect_flush(const struct fixture *f, unsigned *at,
                         unsigned first, unsigned count, uint32_t total, uint32_t bits)
{
    const uint32_t a = meta_address(first);
    expect_pair(f, at, EV_META_READ, a, (length[first] << 3) | bits);
    expect_pair(f, at, EV_META_WRITE, a, (total << 3) | bits);
    expect_calls(f, at, first, count, total);
    CHECK(f->meta[first] == ((total << 3) | bits));
}

static void expect_full(const struct fixture *f, unsigned *at, unsigned b,
                        unsigned next)
{
    expect_pair(f, at, EV_BLOCK, raw_block[b], token[b]);
    expect_pair(f, at, EV_LINK, cached_block[b] + 0x78u, raw_block[next]);
}

static void accept_tail(struct fixture *f, unsigned *at, int has_tail,
                        const struct rxagg_block_return *tail, unsigned b)
{
    CHECK(*at == f->used); /* No partial-tail post during the walk. */
    CHECK(has_tail == 1 && tail->raw == raw_block[b] && tail->token == token[b]);
    /* The caller forwards this handoff; no indication/phase writes are mocked. */
    recycle_block(f, tail->raw, tail->token);
    expect_pair(f, at, EV_BLOCK, raw_block[b], token[b]);
}

static void test_packet(unsigned n, unsigned busy_mask, int s3_anchor)
{
    struct fixture f = {0};
    const struct rxagg_ops ops = make_ops(&f);
    struct rxagg_state state;
    struct rxagg_block_return tail = {0};
    const uint32_t first_bits = s3_anchor ? 1u : 0x00b40007u;
    unsigned i, at = 0u;
    int has_tail;

    f.busy_mask = busy_mask;
    f.link[0] = raw_block[1];
    for (i = 0; i < n; ++i)
        place(&f, i / 5u, i % 5u, i, i + 1u < n, s3_anchor ? 0u : 1u,
              s3_anchor ? 0u : i == 0u ? 0x5au : 0x33u, !s3_anchor);
    rxagg_begin(&state, s3_anchor ? 0x04150400u : 0x14150008u);
    has_tail = rxagg_consume_entry(&state, &base_cfg, &ops,
                                   raw_block[0], 0x01000000u | (n << 4), &tail);
    for (i = 0; i < n; ++i) {
        expect_descriptor(&f, &at, i / 5u, i % 5u, i);
        if (i == 0u) {
            const uint32_t value = (length[0] << 3) | (n == 1u ? 0x10b40006u : first_bits);
            expect_pair(&f, &at, EV_META_WRITE, meta_address(0u), value);
            if (n == 1u)
                CHECK(f.meta[0] == value);
        }
        if (i + 1u == n) {
            if (n == 1u)
                expect_calls(&f, &at, 0u, 1u, 984u);
            else
                expect_flush(&f, &at, 0u, n, totals[n - 1u], first_bits);
        }
        if (i == 4u)
            expect_full(&f, &at, 0u, 1u);
    }
    if (n == 5u)
        CHECK(has_tail == 0);
    else
        accept_tail(&f, &at, has_tail, &tail, n < 5u ? 0u : 1u);
    CHECK(at == f.used && state.count == 0u && state.discarding == 0u);
    for (i = 1; i < SOURCES; ++i)
        CHECK(f.meta[i] == 0x00140006u + i);
}

static void test_split_entries(void)
{
    struct fixture f = {0};
    const struct rxagg_ops ops = make_ops(&f);
    struct rxagg_state state;
    struct rxagg_block_return tail = {0};
    unsigned i, at = 0u;
    int has_tail;

    /* Seven fragments, split 4 + 0 + 3 across accepted address entries. */
    for (i = 0; i < 4u; ++i)
        place(&f, 0u, i, i, 1, 2u, 0x7fu, 1);
    for (i = 0; i < 3u; ++i)
        place(&f, 2u, i, 4u + i, i != 2u, 1u, 0x15u, 0);
    rxagg_begin(&state, 0x24150400u);
    has_tail = rxagg_consume_entry(&state, &base_cfg, &ops, raw_block[0], 0x01000040u, &tail);
    for (i = 0; i < 4u; ++i) {
        expect_descriptor(&f, &at, 0u, i, i);
        if (i == 0u)
            expect_pair(&f, &at, EV_META_WRITE, meta_address(0u), (984u << 3) | 5u);
        CHECK(f.owner[i] == CALLER);
    }
    accept_tail(&f, &at, has_tail, &tail, 0u);
    CHECK(rxagg_consume_entry(&state, &base_cfg, &ops, raw_block[1], 0x01000000u, &tail) == 0);
    CHECK(at == f.used);
    has_tail = rxagg_consume_entry(&state, &base_cfg, &ops, raw_block[2], 0x01000030u, &tail);
    for (i = 0; i < 3u; ++i)
        expect_descriptor(&f, &at, 2u, i, 4u + i);
    expect_flush(&f, &at, 0u, 7u, 3489u, 5u);
    accept_tail(&f, &at, has_tail, &tail, 2u);
    CHECK(at == f.used && state.count == 0u);
    for (i = 1; i < SOURCES; ++i)
        CHECK(f.meta[i] == 0x00140006u + i);
}

static void test_two_full_blocks(void)
{
    struct fixture f = {0};
    const struct rxagg_ops ops = make_ops(&f);
    struct rxagg_state state;
    struct rxagg_block_return tail = {0};
    unsigned i, at = 0u;

    /* Three packets (6, 3, 1) in ten descriptors of one address entry. */
    f.link[0] = raw_block[1];
    f.link[1] = raw_block[2];
    for (i = 0; i < 10u; ++i)
        place(&f, i / 5u, i % 5u, i, i != 5u && i != 8u && i != 9u, 0u, 0u, 0);
    rxagg_begin(&state, 0x04150400u);
    CHECK(rxagg_consume_entry(&state, &base_cfg, &ops, raw_block[0], 0x010000a0u, &tail) == 0);
    for (i = 0; i < 10u; ++i) {
        expect_descriptor(&f, &at, i / 5u, i % 5u, i);
        if (i == 0u || i == 6u)
            expect_pair(&f, &at, EV_META_WRITE, meta_address(i), (length[i] << 3) | 1u);
        if (i == 5u)
            expect_flush(&f, &at, 0u, 6u, 2980u, 1u);
        if (i == 8u)
            expect_flush(&f, &at, 6u, 3u, 713u, 1u);
        if (i == 9u) {
            expect_pair(&f, &at, EV_META_WRITE, meta_address(i), 256u << 3);
            expect_calls(&f, &at, i, 1u, 256u);
        }
        if (i == 4u)
            expect_full(&f, &at, 0u, 1u);
        if (i == 9u)
            expect_full(&f, &at, 1u, 2u);
    }
    CHECK(at == f.used && state.count == 0u);
}

static void test_single_routes(void)
{
    static const struct {
        uint32_t ind0, mark;
        uint8_t gate;
        int alternate;
    } cases[] = {
        {0x24150008u, 0x20000000u, 0u, 0},
        {0x04150400u, 0u, 0u, 0},
        {0x04150008u, 0u, 1u, 0},
        {0x04150008u, 0u, 0u, 1}
    };
    unsigned c;
    for (c = 0; c < sizeof cases / sizeof cases[0]; ++c) {
        struct fixture f = {0};
        const struct rxagg_ops ops = make_ops(&f);
        struct rxagg_config cfg = base_cfg;
        struct rxagg_state state;
        struct rxagg_block_return tail = {0};
        const uint32_t value = (984u << 3) | cases[c].mark | 4u;
        unsigned at = 0u;
        int has_tail;

        cfg.singleton_gate = cases[c].gate;
        place(&f, 0u, 0u, 0u, 0, 2u, 0x7fu, 1);
        rxagg_begin(&state, cases[c].ind0);
        has_tail = rxagg_consume_entry(&state, &cfg, &ops, raw_block[0], 0x01000010u, &tail);
        expect_descriptor(&f, &at, 0u, 0u, 0u);
        expect_pair(&f, &at, EV_META_WRITE, meta_address(0u), value);
        if (cases[c].alternate) {
            expect_pair(&f, &at, EV_DIVERT, 7u, value);
            CHECK(f.owner[0] == ALTERNATE);
        } else {
            expect_calls(&f, &at, 0u, 1u, 984u);
        }
        accept_tail(&f, &at, has_tail, &tail, 0u);
        CHECK(at == f.used && f.meta[0] == value && state.count == 0u);
    }
}

int main(void)
{
    unsigned n;
    for (n = 1; n <= 7u; ++n)
        test_packet(n, 0u, 0);
    test_packet(2u, 0u, 1); /* s3's exact two-source call vector and metadata. */
    test_packet(1u, 1u, 0);
    test_packet(7u, (1u << 0) | (1u << 3) | (1u << 6), 0);
    test_split_entries();
    test_two_full_blocks();
    test_single_routes();
    puts("RX aggregation reference tests passed");
    return 0;
}
