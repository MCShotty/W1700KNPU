/* Hosted record-only test. From the repo root, with this file beside records.c:
 * cc -std=c11 -O2 -Wall -Wextra -Werror -I firmware/npu/rx-reader \
 *    "$proposal/test_records.c" -o /tmp/test_records
 * /tmp/test_records
 */
#include "reader.h"
#include <stdio.h>
#include <stdlib.h>

static unsigned step_number;
#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d (record %u): %s\n", __FILE__, __LINE__, step_number, #x); \
    exit(EXIT_FAILURE); \
} } while (0)

enum op { READ32, WRITE32, ENQUEUE, RELEASE, SINGLETON, DIAGNOSTIC };
struct event { enum op op; uint32_t a[8]; };
static const struct event *next, *end;

#define RD(a, v) {READ32, {(a), (v)}}
#define WR(a, v) {WRITE32, {(a), (v)}}
#define POOL(v)  RD(0x3e90396cu, (v))
#define ENQ(id, total, flags, len, rc) {ENQUEUE, {(id), (total), 0u, 0u, 1u, (flags), (len), (rc)}}
#define FREE(id) {RELEASE, {(id)}}
#define HAND(ind, id, meta, a) {SINGLETON, {(ind), (id), (meta), (a)}}
#define OVERSIZE {DIAGNOSTIC, {0x8401c6e4u}}
#define RAW_POOL 0x87000000u

static const uint32_t *take(enum op op)
{
    CHECK(next != end && next->op == op);
    return (next++)->a;
}

static uint32_t read_word(uint32_t address)
{
    const uint32_t *a = take(READ32);
    CHECK(address == a[0]);
    return a[1];
}

static void write_word(uint32_t address, uint32_t word)
{
    const uint32_t *a = take(WRITE32);
    CHECK(address == a[0] && word == a[1]);
}

/* Compile the proposed source with only the two word accesses intercepted. */
#define rxr_u32 read_word
#define rxr_s32 write_word
#include "records.c"
#undef rxr_u32
#undef rxr_s32

uint32_t rxr_enqueue(uint32_t id, uint32_t total, uint32_t flow, uint32_t reason,
                     uint32_t group, uint32_t flags, uint32_t length)
{
    const uint32_t *a = take(ENQUEUE);
    CHECK(id == a[0] && total == a[1] && flow == a[2] && reason == a[3]);
    CHECK(group == a[4] && flags == a[5] && length == a[6]);
    return a[7];
}

void rxr_release(uint32_t id) { CHECK(id == take(RELEASE)[0]); }

void rxr_diagnostic(const char *literal)
{
    CHECK((uintptr_t)literal == (uintptr_t)take(DIAGNOSTIC)[0]);
}

void rxr_singleton(uint32_t indication, uint16_t id, uint32_t metadata, uint32_t header)
{
    const uint32_t *a = take(SINGLETON);
    CHECK(indication == a[0] && id == a[1] && metadata == a[2] && header == a[3]);
}

static void step(struct rxr_packet *p, uint32_t ind, uint32_t w4, uint32_t wc,
                 uint16_t id, const struct event *events, size_t n)
{
    ++step_number;
    next = events;
    end = events + n;
    rxr_record(p, ind, w4, wc, id);
    CHECK(next == end);
}

#define RECORD(p, ind, w4, wc, id, ...) do { \
    const struct event events_[] = { __VA_ARGS__ }; \
    step((p), (ind), (w4), (wc), (id), events_, sizeof events_ / sizeof events_[0]); \
} while (0)

static void idle(const struct rxr_packet *p)
{
    CHECK(p->count == 0u && p->total == 0u && p->discarding == 0u);
}

static void singletons(struct rxr_packet *p)
{
    static const uint32_t ind[] = {0x14150008u, 0x24150400u, 0x04150400u, 0x04150008u};
    static const uint32_t metadata[] = {0x190cu, 0x00b4190au, 0x190cu, 0x1908u};
    for (uint32_t mode = 0; mode < 4u; ++mode) {
        const uint16_t id = (uint16_t)(0xfff0u + mode);
        RECORD(p, ind[mode], 0xc3213dafu | (mode << 14),
               (mode & 1u) ? 0xfdffffffu : 0x02000000u, id,
               POOL(0xd7008000u), HAND(ind[mode], id, metadata[mode], 0x57000000u + 0x800u * mode));
        idle(p);
    }
}

static void test_aggregates(void)
{
    static const uint16_t id[] = {0x8001u, 13u, 5u, 0xffffu, 0x7fffu, 23u, 0x8000u};
    static const uint32_t arg[] = {0xffff8001u, 13u, 5u, 0xffffffffu, 0x7fffu, 23u, 0xffff8000u};
    static const uint16_t len[] = {984u, 816u, 157u, 289u, 331u, 403u, 509u};
    static const struct { uint32_t total, header, flags[7]; } rows[] = {
        {1800u, 0xa55a3842u, {0x44u, 0x4au}},
        {1957u, 0xa55a3d2au, {0x64u, 0x68u, 0x6eu}},
        {2246u, 0xa55a4632u, {0x84u, 0x88u, 0x8cu, 0x92u}},
        {2577u, 0xa55a508au, {0xa4u, 0xa8u, 0xacu, 0xb0u, 0xb6u}},
        {2980u, 0xa55a5d22u, {0xc4u, 0xc8u, 0xccu, 0xd0u, 0xd4u, 0xdau}},
        {3489u, 0xa55a6d0au, {0xe4u, 0xe8u, 0xecu, 0xf0u, 0xf4u, 0xf8u, 0xfeu}}
    };
    const uint32_t ind = 0x14150008u;
    for (unsigned n = 2; n <= 7u; ++n) {
        struct rxr_packet p = {0};
        struct event finish[4 + 2 * 7];
        size_t used = 0;
        RECORD(&p, ind, 0x83d87dafu, 0xffffffffu, id[0],
               POOL(RAW_POOL), WR(0x43000800u, 0x00b41ec7u));
        CHECK(p.count == 1u && p.id[0] == id[0] && p.length[0] == len[0] && p.total == len[0]);
        for (unsigned i = 1; i + 1u < n; ++i) {
            RECORD(&p, ind, ((uint32_t)len[i] << 16) | 0x47f0u, 0x02000000u, id[i], POOL(RAW_POOL));
            CHECK(p.count == i + 1u && p.discarding == 0u);
            if (n == 7u && i == 3u) {
                /* Resume the same p on the next ticket; a separate invocation
                 * context must not inherit the four pending fragments. */
                struct rxr_packet other = {0};
                singletons(&other);
            }
        }

        /* Separate scripted values force consumption of the fresh pool read
         * and the old header word, not reuse of first-fragment metadata. */
        finish[used++] = (struct event)POOL(RAW_POOL);
        finish[used++] = (struct event)POOL(0xc8000000u);
        finish[used++] = (struct event)RD(0x44000800u, 0xa55b3592u);
        finish[used++] = (struct event)WR(0x44000800u, rows[n - 2u].header);
        for (unsigned i = 0; i < n; ++i) {
            const uint32_t busy = n == 7u && (i == 0u || i == 3u || i + 1u == n);
            finish[used++] = (struct event)ENQ(arg[i], rows[n - 2u].total, rows[n - 2u].flags[i], len[i], busy);
            if (busy)
                finish[used++] = (struct event)FREE(id[i]);
        }
        step(&p, ind, 0xc000b7f0u | ((uint32_t)len[n - 1u] << 16), 0x02000000u,
             id[n - 1u], finish, used);
        idle(&p);
    }
}

static void test_oversize(void)
{
    struct rxr_packet p = {0};
    const uint32_t ind = 0x04150400u;
    RECORD(&p, ind, 0x00130000u, 0u, 0x8000u, POOL(RAW_POOL), WR(0x43000000u, 0x99u));
    for (uint16_t id = 2u; id <= 6u; ++id)
        RECORD(&p, ind, 0x00130000u, 0u, id, POOL(RAW_POOL));
    CHECK(p.count == 6u && p.total == 114u && p.discarding == 0u);
    RECORD(&p, ind, 0x00130000u, 0u, 0xffffu, POOL(RAW_POOL), OVERSIZE,
           FREE(0x8000u), FREE(2u), FREE(3u), FREE(4u), FREE(5u), FREE(6u), FREE(0xffffu));
    CHECK(p.count == 0u && p.total == 0u && p.discarding != 0u);
    RECORD(&p, ind, 0x00130000u, 0u, 0x8001u, POOL(RAW_POOL), FREE(0x8001u));
    CHECK(p.discarding != 0u);
    RECORD(&p, ind, 0x40130000u, 0u, 0xfffdu, POOL(RAW_POOL), FREE(0xfffdu));
    idle(&p);

    /* The next terminal record is a singleton; then assembly works again. */
    singletons(&p);
    RECORD(&p, ind, 0x03d80000u, 0u, 7u, POOL(RAW_POOL), WR(0x47003800u, 0x1ec1u));
    RECORD(&p, ind, 0x43300000u, 0u, 13u, POOL(RAW_POOL), POOL(RAW_POOL),
           RD(0x47003800u, 0x1ec1u), WR(0x47003800u, 0x3841u),
           ENQ(7u, 1800u, 0x44u, 984u, 0u), ENQ(13u, 1800u, 0x4au, 816u, 0u));
    idle(&p);
}

int main(void)
{
    test_aggregates();
    test_oversize();
    puts("record contract passed");
    return 0;
}
