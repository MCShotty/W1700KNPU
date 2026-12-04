/* Hosted test; repo is the project root. Compile this TU alone:
 * cc -std=c11 -O2 -Wall -Wextra -Werror -I"$repo/firmware/npu/rx-consumer" retire_test.c -o retire_test
 * ./retire_test
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include "stage.h"

struct event { char kind; unsigned width; uint32_t addr, value, reply; };
static const struct event *script;
static size_t seen, len;
static const char *name;

static uint32_t see(char kind, unsigned width, uint32_t addr, uint32_t value)
{
    if (seen < len) {
        const struct event *e = &script[seen];
        if (e->kind == kind && e->width == width && e->addr == addr && e->value == value) {
            ++seen;
            return e->reply;
        }
    }
    fprintf(stderr, "%s[%zu]: unexpected %c/%u addr=%#" PRIx32 " value=%#" PRIx32 "\n",
            name, seen, kind, width, addr, value);
    exit(EXIT_FAILURE);
}

/* Only host test doubles; the firmware TU uses the real stage.h bindings. */
uint32_t rxs_attempt(uint32_t slot, uint32_t id) { return see('A', 0, slot, id); }
void rxs_free(uint32_t id) { (void)see('F', 0, 0, id); }
#define rxs_u8(a)     ((uint8_t)see('R', 1, (a), 0))
#define rxs_u16(a)    ((uint16_t)see('R', 2, (a), 0))
#define rxs_u32(a)    see('R', 4, (a), 0)
#define rxs_w8(a,v)   ((void)see('W', 1, (a), (uint8_t)(v)))
#define rxs_w16(a,v)  ((void)see('W', 2, (a), (uint16_t)(v)))
#define rxs_w32(a,v)  ((void)see('W', 4, (a), (v)))
#include "retire.c"

/* Literal oracle from native e6aa..e6b6, e658..e6a2 and e5f6.
 * Exact write widths exclude any touch to padding at slot+9..11.
 * Pointer replies change between entries; tagged ID words exercise narrowing.
 */
enum { FIFO_CELL = 0x3e904594, STAT_CELL = 0x3e901f18, OUT_CELL = 0x3e902a7a };
#define R4(a,v)        { 'R', 4, (a), 0, (v) }
#define W(n,a,v)       { 'W', (n), (a), (v), 0 }
#define A(slot,id,out) { 'A', 0, (slot), (id), (out) }
#define F(id)          { 'F', 0, 0, (id), 0 }

static const struct event wrapped[] = {
    R4(FIFO_CELL, 0x10000000), R4(0x100005f4, 0x80000007u),
    A(0x100005f4, 0x80000007u, 0x40000009u), F(9),
    W(4, 0x100005f4, UINT32_MAX), W(4, 0x100005f8, 0),
    R4(STAT_CELL, 0x10002000), W(1, 0x100005fc, 0),
    R4(0x100020c0, UINT32_MAX), W(4, 0x100020c0, 0),

    R4(FIFO_CELL, 0x10001000), R4(0x10001000, 0x2000000du),
    A(0x10001000, 0x2000000du, 0xc000000fu), F(15),
    W(4, 0x10001000, UINT32_MAX), W(4, 0x10001004, 0),
    R4(STAT_CELL, 0x10003000), W(1, 0x10001008, 0),
    R4(0x100030c0, 41), W(4, 0x100030c0, 42),
    W(2, OUT_CELL, 1)
};

static const struct event rejected[] = {
    R4(FIFO_CELL, 0x10000000), R4(0x100000cc, 0x80000015u), F(21),
    W(4, 0x100000cc, UINT32_MAX), W(4, 0x100000d0, 0),
    R4(STAT_CELL, 0x10002000), W(1, 0x100000d4, 0),
    R4(0x100020c0, 9), W(4, 0x100020c0, 10),
    W(2, OUT_CELL, 18)
};

static const struct event empty_commit[] = { W(2, OUT_CELL, 17) };

static void run(const char *label, struct rxs_batch batch, const struct event *s, size_t n)
{
    name = label;
    script = s;
    seen = 0;
    len = n;
    rxs_retire(&batch);
    if (seen != len) {
        fprintf(stderr, "%s: stopped at event %zu of %zu\n", name, seen, len);
        exit(EXIT_FAILURE);
    }
}

#define LEN(a) (sizeof(a) / sizeof((a)[0]))
int main(void)
{
    run("valid wrap", (struct rxs_batch){.head=127, .accepted=2, .valid=1, .commit=1},
        wrapped, LEN(wrapped));
    run("rejected group", (struct rxs_batch){.head=17, .accepted=1, .commit=1},
        rejected, LEN(rejected));
    run("zero accepted, commit", (struct rxs_batch){.head=17, .commit=1},
        empty_commit, LEN(empty_commit));
    run("initially unowned", (struct rxs_batch){.head=17}, NULL, 0);
    return 0;
}
