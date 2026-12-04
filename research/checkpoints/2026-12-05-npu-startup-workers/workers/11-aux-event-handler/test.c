#ifndef W19_HOSTED
#error "test.c requires W19_HOSTED; use only the offline shim"
#endif

#include "aux_8f6e.h"
#include "w19.h"

#include <stdio.h>
#include <stdlib.h>

/* Independent expectations. All addresses are lookup keys, never pointers. */
#define COUNT     0x1fb50fe4u
#define STATUS    0x1fb50fe0u
#define DATA      0x1fb50fdcu
#define STATS_PTR 0x3e901f08u
#define STATS_A   0x1000u
#define STATS_B   0x2000u

enum op { OP_READ, OP_WRITE, OP_CALL };

struct event {
    enum op op;
    uint32_t address;
    unsigned n;       /* width for read/write, arity for call */
    uint32_t args[4];  /* write value in args[0]; zero in unused slots */
    uint32_t result;
};

#define RD(a, v) { OP_READ, (a), 4u, { 0u, 0u, 0u, 0u }, (v) }
#define WR(a, v) { OP_WRITE, (a), 4u, { (v), 0u, 0u, 0u }, 0u }
#define Q4D0E(id, r) { OP_CALL, 0x84004d0eu, 1u, { (id), 0u, 0u, 0u }, (r) }
#define CB074(id, lo, hi, r) \
    { OP_CALL, 0x8400b074u, 3u, { (id), (lo), (hi), 0u }, (r) }
#define OWNER WR(STATUS, 0x40000000u)

static const struct event *script;
static size_t script_len, at;
static const char *case_name;

static _Noreturn void fail(const char *why)
{
    fprintf(stderr, "%s: event %zu of %zu (zero-based): %s\n",
            case_name, at, script_len, why);
    exit(EXIT_FAILURE);
}

static uint32_t replay(enum op op, uint32_t address, unsigned n,
                       uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3)
{
    if (at >= script_len) {
        fail("unexpected extra event");
    }
    const struct event *e = &script[at];
    if (e->op != op || e->address != address || e->n != n) {
        fail("wrong operation, address, width or arity");
    }
    if (e->args[0] != a0 || e->args[1] != a1 ||
        e->args[2] != a2 || e->args[3] != a3) {
        fail("wrong write value or call arguments");
    }
    ++at;
    return e->result;
}

uint32_t w19_read(uint32_t address, unsigned width)
{
    return replay(OP_READ, address, width, 0u, 0u, 0u, 0u);
}

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    (void)replay(OP_WRITE, address, width, value, 0u, 0u, 0u);
}

uint32_t w19_call(uint32_t address, unsigned argc, uint32_t a0, uint32_t a1,
                  uint32_t a2, uint32_t a3)
{
    return replay(OP_CALL, address, argc, a0, a1, a2, a3);
}

static const struct event zero_count[] = {
    RD(COUNT, 0x45f20000u),
};

static const struct event initial_stop[] = {
    RD(COUNT, 2u), RD(STATUS, 0x80010023u),
};

static const struct event direct_one[] = {
    RD(COUNT, 0xa5a50001u), RD(STATUS, 0x00018005u),
    Q4D0E(0x8005u, 0x13579bdfu),
    RD(STATS_PTR, STATS_A), RD(STATS_A + 4u, 8u), WR(STATS_A + 4u, 9u),
    OWNER,
};

static const struct event zero_from_b074[] = {
    RD(COUNT, 1u), RD(STATUS, 0x00001234u), RD(DATA, 0xaab5bcdeu),
    CB074(0x1234u, 0xbcdeu, 0x15u, 0u),
    RD(STATS_PTR, STATS_A), RD(STATS_A + 8u, 17u), WR(STATS_A + 8u, 18u),
    OWNER,
};

static const struct event reread_then_stop[] = {
    RD(COUNT, 3u), RD(STATUS, 0x00000023u), RD(DATA, 0x0011bb02u),
    CB074(0x23u, 0xbb02u, 0x11u, 0u), RD(STATS_PTR, 0u),
    OWNER,

    /* Check signed vs unsigned encoding at the stubs, not a live index. */
    RD(STATUS, 0x0000fffeu), RD(DATA, 0xd7afcafeu),
    CB074(0xfffffffeu, 0xcafeu, 0x0fu, 2u),
    RD(STATS_PTR, STATS_A), RD(STATS_A + 8u, 18u), WR(STATS_A + 8u, 19u),
    Q4D0E(0xfffeu, 0xfedcb678u),
    RD(STATS_PTR, STATS_B), RD(STATS_B + 0xcu, UINT32_MAX), WR(STATS_B + 0xcu, 0u),
    OWNER,

    RD(STATUS, 0x80010017u),
};

static void run(const char *name, const struct event *events, size_t len,
                uint32_t entry_a0, uint32_t want_a0)
{
    case_name = name;
    script = events;
    script_len = len;
    at = 0u;
    const uint32_t got_a0 = w19_aux_service_8f6e(entry_a0);
    if (at != script_len) {
        fail("missing event");
    }
    if (got_a0 != want_a0) {
        fail("wrong outgoing a0");
    }
}

#define RUN(s, in, out) run(#s, (s), sizeof(s) / sizeof((s)[0]), (in), (out))

int main(void)
{
    RUN(zero_count, 0xbadc0ffeu, 0xbadc0ffeu);
    RUN(initial_stop, 0x12345678u, 0x12345678u);
    RUN(direct_one, 0x12345678u, 0x13579bdfu);
    RUN(zero_from_b074, 0x12345678u, 0u);
    RUN(reread_then_stop, 0x12345678u, 0xfedcb678u);
    puts("8f6e: hosted event checks passed");
    return EXIT_SUCCESS;
}
