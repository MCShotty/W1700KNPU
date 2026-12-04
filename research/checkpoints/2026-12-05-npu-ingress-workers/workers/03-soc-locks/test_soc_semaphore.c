#ifndef W19_HOSTED
#error "This test must be built with W19_HOSTED."
#endif

#include "soc_semaphore.h"
#include "w19.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

enum event_kind { HART, WRITE, READ, RET };
struct event {
    enum event_kind kind;
    uint32_t address;
    uint32_t word;
};

static struct trace_cursor {
    const char *name;
    const struct event *events;
    size_t count;
    size_t next;
} trace;

static _Noreturn void fail(const char *condition)
{
    fprintf(stderr, "%s (trace cursor %zu/%zu): %s\n",
            trace.name, trace.next, trace.count, condition);
    abort();
}

#define CHECK(p) do { if (!(p)) fail(#p); } while (0)

static uint32_t step(enum event_kind kind, uint32_t address)
{
    CHECK(trace.next < trace.count);
    const struct event *e = &trace.events[trace.next];
    CHECK(e->kind == kind);
    CHECK(e->address == address);
    ++trace.next;
    return e->word;
}

uint32_t w19_call(uint32_t address, unsigned argc, uint32_t a0,
                  uint32_t a1, uint32_t a2, uint32_t a3)
{
    CHECK(argc == 0u);
    CHECK((a0 | a1 | a2 | a3) == 0u);
    return step(HART, address);
}

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    CHECK(width == 4u);
    CHECK(step(WRITE, address) == value);
}

uint32_t w19_read(uint32_t address, unsigned width)
{
    CHECK(width == 4u);
    return step(READ, address);
}

void w19_fence(void)
{
    fail("unexpected fence");
}

/* Golden transactions use literal addresses and words, not the reconstruction's
 * masks or address calculation. Reads are externally scripted observations. */
#define TRY(h, req_addr, req, status_addr, status, a0) \
    { HART, 0x84004212u, (h) }, { WRITE, (req_addr), (req) }, \
    { READ, (status_addr), (status) }, { RET, 0u, (uint32_t)(a0) }
#define RELEASE(h, addr, value) \
    { HART, 0x84004212u, (h) }, { WRITE, (addr), (value) }, { RET, 0u, 0u }

static const struct event delayed_hart0[] = {
    /* The owner byte matches even before the grant bit is set. */
    TRY(0u, 0x1ec03180u, 0x40u, 0x1ec03000u, 0u, -1),
    TRY(0u, 0x1ec03180u, 0x40u, 0x1ec03000u, 0u, -1),
    TRY(0u, 0x1ec03180u, 0x40u, 0x1ec03000u, 0x10000u, 0),
    RELEASE(0u, 0x1ec03200u, 0u),
};

static const struct event busy_hart5[] = {
    /* Grant bit set, owner is hart 1, not hart 5 (same bank). No release. */
    TRY(5u, 0x1ec031c8u, 0x540u, 0x1ec03448u, 0x10100u, -1),
};

static const struct event delayed_hart5[] = {
    TRY(5u, 0x1ec031c8u, 0x540u, 0x1ec03448u, 0x10100u, -1),
    TRY(5u, 0x1ec031c8u, 0x540u, 0x1ec03448u, 0u, -1),
    TRY(5u, 0x1ec031c8u, 0x540u, 0x1ec03448u, 0x10500u, 0),
    RELEASE(5u, 0x1ec03648u, 0x500u),
};

static const struct event last_slot[] = {
    TRY(2u, 0x1ec031fcu, 0x240u, 0x1ec0387cu, 0x10200u, 0),
    RELEASE(2u, 0x1ec03a7cu, 0x200u),
};

static const struct event shared_slot_hart7[] = {
    TRY(7u, 0x1ec031c8u, 0x740u, 0x1ec03c48u, 0x10700u, 0),
    RELEASE(7u, 0x1ec03e48u, 0x700u),
};

#define LEFT_CANARY  0x81726354u
#define RIGHT_CANARY 0x4b5a6978u
#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

static void check_descriptor(const volatile uint32_t *d, uint32_t word)
{
    CHECK(d[0] == LEFT_CANARY);
    CHECK(d[1] == word);
    CHECK(d[2] == RIGHT_CANARY);
}

static void run_case(const char *name, uint32_t word, const struct event *events,
                     size_t count, bool retry)
{
    volatile uint32_t d[3] = { LEFT_CANARY, word, RIGHT_CANARY };
    trace = (struct trace_cursor){name, events, count, 0u};

    int32_t rc;
    do {
        rc = w19_sem_try_acquire_64b4(&d[1]);
        CHECK(step(RET, 0u) == (uint32_t)rc);
        check_descriptor(d, word);
        /* Caller policy for the delayed fixtures: no retry count or timeout.
         * The trace rejects divergence; it never substitutes a grant. */
    } while (retry && rc != 0);

    if (rc == 0) {
        const uint32_t release_rc = w19_sem_release_651c(&d[1]);
        CHECK(step(RET, 0u) == release_rc);
        check_descriptor(d, word);
    }
    CHECK(trace.next == trace.count);
}

int main(void)
{
    run_case("delayed-hart0", 0u, delayed_hart0, COUNT(delayed_hart0), true);
    run_case("busy-hart5", 0x5a5a0012u, busy_hart5, COUNT(busy_hart5), false);
    run_case("delayed-hart5", 0x5a5a0012u, delayed_hart5, COUNT(delayed_hart5), true);
    run_case("last-slot", 0xffff001fu, last_slot, COUNT(last_slot), false);
    run_case("shared-slot-hart7", 0x5a5a0012u, shared_slot_hart7,
             COUNT(shared_slot_hart7), false);
    puts("ok: semaphore traces and descriptor canaries");
    return 0;
}
