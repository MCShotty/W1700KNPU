/* Standalone host oracle for the selected cold ring gate (s2). No MMIO. */
#include <assert.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PAGE       UINT32_C(0x1000)
#define POOL       UINT32_C(0x1000000)
#define RAW_LO     UINT32_C(0x80000000)
#define RAW_HI     UINT32_C(0xc0000000)
#define REQ_BYTES  UINT32_C(256)
#define TX0_BYTES  (1024 * UINT32_C(208))
#define TX1_BYTES  (512 * UINT32_C(208))
#define RX_BYTES   (512 * UINT32_C(24))

_Static_assert(TX0_BYTES == 0x34000 && TX1_BYTES == 0x1a000 && RX_BYTES == 0x3000,
               "fixed byte footprints");
_Static_assert(RAW_HI % POOL == 0 && POOL % PAGE == 0, "nested boundaries");

/* s2:30-39 read order: four raw bases, then two TX entry counts. */
struct words { uint32_t w[6]; };
struct request { uint32_t base, bytes; };
struct diagnosis { const char *code; int ring, peer; };
static const uint32_t bytes[4] = { TX0_BYTES, TX1_BYTES, RX_BYTES, RX_BYTES };

static uint32_t alias(uint32_t a)
{
    return (a & UINT32_C(0x3fffffff)) | UINT32_C(0x40000000);
}

static struct diagnosis check(struct request m, const struct words *s)
{
    uint32_t pool = m.base & ~(POOL - 1), page = m.base & ~(PAGE - 1);
    if (m.bytes != REQ_BYTES) return (struct diagnosis){"request-size", -1, -1};
    if (m.base < RAW_LO || m.base > RAW_HI - REQ_BYTES)
        return (struct diagnosis){"request-window", -1, -1};
    if (m.base & 3) return (struct diagnosis){"request-align", -1, -1};
    if (m.base - page > PAGE - REQ_BYTES)
        return (struct diagnosis){"request-page", -1, -1};
    if (s->w[4] != 1024) return (struct diagnosis){"tx-count", 0, -1};
    if (s->w[5] != 512) return (struct diagnosis){"tx-count", 1, -1};
    /* Admission of m proves pool + POOL and page + PAGE are <= RAW_HI. */
    assert(pool >= RAW_LO && pool + POOL <= RAW_HI);
    assert(page >= pool && page + PAGE <= pool + POOL);
    for (int i = 0; i < 4; ++i) {
        uint32_t a = s->w[i], n = bytes[i];
        if (a & (PAGE - 1)) return (struct diagnosis){"ring-align", i, -1};
        if (a < pool) return (struct diagnosis){"pool-low", i, -1};
        if (a - pool > POOL - n) return (struct diagnosis){"pool-end", i, -1};
        /* Only add inside a proved extent; all earlier slots passed this too. */
        uint32_t end = a + n;
        assert(end > a && end <= pool + POOL);
        if (a < page + PAGE && page < end)
            return (struct diagnosis){"mailbox", i, -1};
        for (int j = 0; j < i; ++j)
            if (a < s->w[j] + bytes[j] && s->w[j] < end)
                return (struct diagnosis){"overlap", i, j};
    }
    return (struct diagnosis){"ok", -1, -1};
}

static int same(const struct words *a, const struct words *b)
{
    for (int i = 0; i < 6; ++i)
        if (a->w[i] != b->w[i]) return 0;
    return 1;
}

enum action { OTHER, REFRESH, RUN };
/* A transcript input, not a simulated barrier. bound: -1 unknown, 0 no, 1 yes. */
struct iteration {
    enum action action;
    uint32_t epoch, tag;
    struct request mb;
    uint32_t active, afault, bfault, closed, request, released, armed;
    int bound;
    const struct words *saved, *observed, *confirmed;
};

enum kind { SAVE_RAW, WORD, FENCE, BYTE, CACHE_EPOCH };
struct event { enum kind kind; uint32_t address, value; };
struct result {
    uint32_t tag;
    const struct words *saved;
    unsigned samples, n;
    const char *geometry;
    struct event log[10];
};

static void event(struct result *r, enum kind kind, uint32_t addr, uint32_t value)
{
    assert(r->n < sizeof(r->log) / sizeof(r->log[0]));
    r->log[r->n++] = (struct event){kind, addr, value};
}

/* Describe s2:83-95,129-133. These records are data, not stores or fences. */
static void install_plan(struct result *r, uint32_t epoch, const struct words *s)
{
    static const uint32_t cell[6] = {
        0x3e904718, 0x3e904714, 0x3e904710, 0x3e90470c, 0x3e904728, 0x3e904724
    };
    r->saved = s;
    event(r, SAVE_RAW, 0, 0);
    for (int i = 0; i < 6; ++i)
        event(r, WORD, cell[i], i < 4 ? alias(s->w[i]) : s->w[i]);
    event(r, FENCE, 0, 0);
    event(r, BYTE, UINT32_C(0x3e90472c), 1);
    r->tag = epoch;
    event(r, CACHE_EPOCH, 0, epoch);
}

static const char *compare(const struct iteration *in, struct result *r)
{
    if (in->active || in->afault || in->bfault) return "window-busy-or-fault";
    if (!in->closed && (!in->tag || in->request != in->tag ||
                        in->released != in->tag || in->armed != in->tag))
        return "fault-open-state";
    if (in->action == REFRESH) {
        if (!in->closed || in->bound == 0) return "window-refresh-prerequisite";
        if (in->bound < 0) return "unavailable-bound";
        if (!in->epoch) return "unsupported-zero-epoch";
        if (!in->observed || !in->confirmed) return "unavailable-samples";
        r->samples = 2;
        if (in->tag == in->epoch && (!same(in->observed, in->saved) ||
                                     !same(in->confirmed, in->saved)))
            return "fault-refresh-drift";
        r->geometry = check(in->mb, in->observed).code;
        if (strcmp(r->geometry, "ok") != 0) return "window-geometry";
        if (!same(in->observed, in->confirmed)) return "window-unstable";
        if (in->tag != in->epoch) {
            install_plan(r, in->epoch, in->observed);
            return "refresh-publish";
        }
        return "refresh-reuse";
    }
    if (in->action == RUN) {
        if (in->tag != in->epoch || in->bound == 0) return "fault-run-prerequisite";
        if (in->bound < 0) return "unavailable-bound";
        if (!in->epoch) return "unsupported-zero-epoch";
        if (!in->observed) return "unavailable-samples";
        r->samples = 1;
        return same(in->saved, in->observed) ? "run-match" : "fault-run-drift";
    }
    return "window-other";
}

/* Widen ends for diagnostics ONLY, so even rejected candidates cannot wrap. */
static void print_range(uint32_t lo, uint64_t hi)
{
    printf("[%" PRIu32 ",%" PRIu64 "]", lo, hi);
}

static void print_geometry(struct request m, const struct words *s)
{
    struct diagnosis d = check(m, s);
    uint32_t pool = m.base & ~(POOL - 1), page = m.base & ~(PAGE - 1);
    printf("{\"code\":\"%s\",\"ring\":%d,\"peer\":%d,\"request\":", d.code, d.ring, d.peer);
    print_range(m.base, (uint64_t)m.base + m.bytes);
    printf(",\"pool\":"); print_range(pool, (uint64_t)pool + POOL);
    printf(",\"mailbox_page\":"); print_range(page, (uint64_t)page + PAGE);
    printf(",\"tx_counts\":[%" PRIu32 ",%" PRIu32 "],\"ranges\":[", s->w[4], s->w[5]);
    for (int i = 0; i < 4; ++i) {
        if (i) putchar(',');
        print_range(s->w[i], (uint64_t)s->w[i] + bytes[i]);
    }
    printf("],\"aliases\":[");
    for (int i = 0; i < 4; ++i) {
        uint32_t a = s->w[i];
        if (i) putchar(',');
        if (a < RAW_LO || (uint64_t)a + bytes[i] > RAW_HI) printf("null");
        else print_range(alias(a), (uint64_t)alias(a) + bytes[i]);
    }
    puts("]}");
}

static void print_step(const char *code, const struct result *r)
{
    printf("{\"code\":\"%s\",\"samples\":%u,\"geometry\":", code, r->samples);
    if (r->geometry) printf("\"%s\"", r->geometry);
    else printf("null");
    printf(",\"cached_epoch\":%" PRIu32 ",\"saved\":", r->tag);
    if (r->saved) {
        putchar('[');
        for (int i = 0; i < 6; ++i) printf("%s%" PRIu32, i ? "," : "", r->saved->w[i]);
        putchar(']');
    } else printf("null");
    printf(",\"events\":[");
    for (unsigned i = 0; i < r->n; ++i) {
        const struct event *e = &r->log[i];
        if (i) putchar(',');
        switch (e->kind) {
        case SAVE_RAW: printf("[\"save-raw\"]"); break;
        case WORD: case BYTE:
            printf("[\"%s\",%" PRIu32 ",%" PRIu32 "]", e->kind == WORD ? "write32" : "write8",
                   e->address, e->value);
            break;
        case FENCE: printf("[\"fence\",\"iorw\",\"iorw\"]"); break;
        case CACHE_EPOCH: printf("[\"cache-epoch\",%" PRIu32 "]", e->value); break;
        }
    }
    puts("]}");
}

/* Strict unsigned decimal/hex; '-' has meaning only in optional fields. */
static int number(const char *s, uint32_t *out)
{
    uint32_t v = 0, radix = 10;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { radix = 16; s += 2; }
    if (!*s) return 0;
    for (; *s; ++s) {
        uint32_t d;
        if (*s >= '0' && *s <= '9') d = (uint32_t)(*s - '0');
        else if (*s >= 'a' && *s <= 'f') d = (uint32_t)(*s - 'a' + 10);
        else if (*s >= 'A' && *s <= 'F') d = (uint32_t)(*s - 'A' + 10);
        else return 0;
        if (d >= radix || v > (UINT32_MAX - d) / radix) return 0;
        v = v * radix + d;
    }
    *out = v;
    return 1;
}

static int sample_arg(int argc, char **argv, int *pos, struct words *buf, const struct words **out)
{
    if (*pos == argc) return 0;
    if (strcmp(argv[*pos], "-") == 0) { ++*pos; *out = NULL; return 1; }
    if (argc - *pos < 6) return 0;
    for (int i = 0; i < 6; ++i)
        if (!number(argv[(*pos)++], &buf->w[i])) return 0;
    *out = buf;
    return 1;
}

static int cli_step(int argc, char **argv)
{
    struct iteration in = {0};
    struct words saved, observed, confirmed;
    int pos = 3;
    if (argc < 18) return 0;
    if (strcmp(argv[2], "refresh") == 0) in.action = REFRESH;
    else if (strcmp(argv[2], "run") == 0) in.action = RUN;
    else if (strcmp(argv[2], "other") != 0) return 0;
    uint32_t *const f[] = { &in.epoch, &in.tag, &in.mb.base, &in.mb.bytes, &in.active,
                           &in.afault, &in.bfault, &in.closed, &in.request, &in.released, &in.armed };
    for (unsigned i = 0; i < sizeof(f) / sizeof(f[0]); ++i)
        if (!number(argv[pos++], f[i])) return 0;
    if (strcmp(argv[pos], "-") == 0) in.bound = -1;
    else {
        uint32_t b;
        if (!number(argv[pos], &b) || b > 1) return 0;
        in.bound = (int)b;
    }
    ++pos;
    if (!sample_arg(argc, argv, &pos, &saved, &in.saved) ||
        !sample_arg(argc, argv, &pos, &observed, &in.observed) ||
        !sample_arg(argc, argv, &pos, &confirmed, &in.confirmed) || pos != argc ||
        ((in.tag != 0) != (in.saved != NULL))) return 0;
    struct result r = { .tag = in.tag, .saved = in.saved };
    const char *code = compare(&in, &r);
    print_step(code, &r);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc == 10 && strcmp(argv[1], "geom") == 0) {
        struct request m;
        struct words s;
        const struct words *p;
        int pos = 4;
        if (number(argv[2], &m.base) && number(argv[3], &m.bytes) &&
            sample_arg(argc, argv, &pos, &s, &p) && p && pos == argc) {
            print_geometry(m, p);
            return 0;
        }
    } else if (argc > 1 && strcmp(argv[1], "step") == 0 && cli_step(argc, argv)) return 0;
    fputs("usage: ring_oracle geom MB_BASE MB_BYTES B0 B1 B2 B3 TX0 TX1\n"
          "       ring_oracle step ACTION EPOCH TAG MB_BASE MB_BYTES ACTIVE AFAULT BFAULT CLOSED"
          " REQUEST RELEASED ARMED BOUND SAVED OBS CONF\n"
          "       ACTION=refresh|run|other; BOUND=0|1|-; SAVED/OBS/CONF: six words each or -\n", stderr);
    return 2;
}
