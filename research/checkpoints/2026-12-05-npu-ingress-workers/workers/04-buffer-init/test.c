#include "buffer_init.h"

#ifndef W19_HOSTED
#define W19_HOSTED 1
#endif
#include "w19.h"

#include <inttypes.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

/* Every access is checked, not just the final image. For a load or call the
 * script also supplies the normal result. Only the mock can stop a held run. */
enum op { STORE, LOAD, CALL };
struct step {
    enum op op;
    uint32_t address;
    unsigned size; /* byte width for memory, argc for a call */
    uint32_t data; /* store value or a0 input; zero for a load */
    uint32_t reply;
};

static struct step script[74000];
static size_t planned, seen;
static bool stop_in_wait;
static jmp_buf wait_stop;

static _Noreturn void fail(const char *what, int line)
{
    fprintf(stderr, "line %d: %s (event %zu of %zu)\n", line, what, seen, planned);
    exit(EXIT_FAILURE);
}

#define CHECK(x) do { if (!(x)) fail(#x, __LINE__); } while (0)
#define LEN(a) (sizeof (a) / sizeof ((a)[0]))

static void add(enum op op, uint32_t a, unsigned n, uint32_t data, uint32_t reply)
{
    CHECK(planned < LEN(script));
    script[planned++] = (struct step){op, a, n, data, reply};
}

static uint32_t take(enum op op, uint32_t a, unsigned n, uint32_t data)
{
    CHECK(seen < planned);
    const struct step *e = &script[seen];
    if (e->op != op || e->address != a || e->size != n || e->data != data) {
        fprintf(stderr,
                "event %zu: got (%u,0x%08" PRIx32 ",%u,0x%08" PRIx32 ")"
                ", expected (%u,0x%08" PRIx32 ",%u,0x%08" PRIx32 ")\n",
                seen, (unsigned)op, a, n, data,
                (unsigned)e->op, e->address, e->size, e->data);
        exit(EXIT_FAILURE);
    }
    ++seen;
    return e->reply;
}

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    (void)take(STORE, address, width, value);
}

uint32_t w19_read(uint32_t address, unsigned width)
{
    return take(LOAD, address, width, 0u);
}

uint32_t w19_call(uint32_t address, unsigned argc, uint32_t a0,
                  uint32_t a1, uint32_t a2, uint32_t a3)
{
    CHECK((a1 | a2 | a3) == 0u); /* Unused hook arguments, not native registers. */
    const uint32_t reply = take(CALL, address, argc, a0);
    if (stop_in_wait && seen == planned) {
        CHECK(address == UINT32_C(0x8400420a) && argc == 1u && a0 == 100u);
        longjmp(wait_stop, 1); /* Stop observation; do not return to the routine. */
    }
    return reply;
}

void w19_fence(void)
{
    fail("unexpected fence", __LINE__);
}

static void start(bool hold)
{
    planned = seen = 0;
    stop_in_wait = hold;
}

static void prefix(void)
{
    static const uint32_t words[][2] = {
        {0x3e901b9c, 0x1c}, {0x3e901ba0, 0},
        {0x3e901ba8, 0x1d}, {0x3e901bac, 0},
        {0x3e901bb8, 0x13}, {0x3e901bbc, 0},
        {0x3e901bc4, 0x14}, {0x3e901bc8, 0}
    };
    for (size_t i = 0; i < LEN(words); ++i)
        add(STORE, words[i][0], 4u, words[i][1], 0u);
}

static void metadata_only(void)
{
    start(false);
    prefix();
    buffer_init_4ccc();
    CHECK(seen == planned && seen == 8u);
}

static void full_init(uint32_t slide, unsigned empty_reads, bool held)
{
    /* Synthetic, disjoint bases and an explicit x3. No host pointer casts. */
    const uint32_t gp = UINT32_C(0x3a000400) + slide;
    const uint32_t first = UINT32_C(0x51001000) + slide;
    const uint32_t second = UINT32_C(0x52002000) + slide;
    const uint32_t pool = UINT32_C(0x53010000) + slide;
    const uint32_t last = UINT32_C(0x54012340) + slide;

    start(held);
    prefix();
    add(CALL, 0x84005200, 1u, 0x8au, first);
    add(STORE, gp + 0x7e0u, 4u, first, 0u);
    for (uint32_t i = 0; i < 16384u; ++i)
        add(STORE, first + 2u*i, 2u, i, 0u);

    add(STORE, 0x3e901ba4, 2u, 0u, 0u);
    add(STORE, gp + 0x7d8u, 2u, 0u, 0u);
    add(CALL, 0x84005200, 1u, 0x12u, second);
    add(STORE, gp + 0x7dcu, 4u, second, 0u);
    for (uint32_t i = 0; i < 28672u; ++i)
        add(STORE, second + 2u*i, 2u, i, 0u);

    for (unsigned i = 0; i < empty_reads; ++i) {
        add(LOAD, 0x3e90469c, 4u, 0u, 0u);
        add(CALL, 0x8400420a, 1u, 100u, 0u);
    }
    if (!held) {
        add(LOAD, 0x3e90469c, 4u, 0u, pool);
        for (uint32_t i = 0; i < 28672u; ++i)
            add(STORE, pool + 2u*i, 2u, 0u, 0u);
        add(CALL, 0x84005200, 1u, 0x1du, last);
        add(STORE, 0x3e901bc0, 4u, last, 0u);
        add(STORE, 0x3e901bb4, 2u, 0u, 0u);
        add(STORE, gp + 0x7ecu, 2u, 0u, 0u);
        CHECK(planned == 73747u + 2u*empty_reads);
        CHECK(buffer_init_4e76(gp) == 0u);
    } else {
        CHECK(empty_reads != 0u && planned == 45070u + 2u*empty_reads);
        if (setjmp(wait_stop) == 0) {
            (void)buffer_init_4e76(gp);
            fail("initializer returned while the pool slot was still zero", __LINE__);
        }
    }
    CHECK(seen == planned);
}

int main(void)
{
    metadata_only();
    full_init(0u, 0u, false);
    full_init(0x00400000u, 3u, false);
    full_init(0x00800000u, 64u, true);
    puts("buffer-init traces: metadata-only, healthy, delayed, still waiting");
    return EXIT_SUCCESS;
}
