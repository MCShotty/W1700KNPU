/* Hosted-only reconstruction test. All addresses are synthetic keys. */
#include "w19.h"

#include <assert.h>
#include <string.h>

uint32_t npu_diag_4f8e(void);

#define FIRST UINT32_C(0x3e901bcc)
#define END   UINT32_C(0x3e901f04)
#define TABLE UINT32_C(0x3e901be4)
#define LOG   UINT32_C(0x840048f4)
#define HEAD  UINT32_C(0x8401b25c)
#define ROW   UINT32_C(0x8401b28c)
#define LIMIT 100u

static uint8_t image[END - FIRST];

enum action { READ, CALL };
struct event {
    enum action action;
    uint32_t address;
    unsigned n;
    uint32_t a0, a1, a2, a3, reply;
};
static struct event script[3u + 3u * LIMIT];
static unsigned length, position;

static void add(struct event e)
{
    assert(length < sizeof script / sizeof script[0]);
    script[length++] = e;
}

static const struct event *take(enum action a, uint32_t address, unsigned n)
{
    assert(position < length);
    const struct event *e = &script[position++];
    assert(e->action == a && e->address == address && e->n == n);
    return e;
}

static unsigned offset(uint32_t address, unsigned n)
{
    assert((n == 2u || n == 4u) && address % n == 0u);
    assert(address >= FIRST && address <= END - n);
    return address - FIRST;
}

static void pack(uint32_t address, unsigned n, uint32_t v)
{
    unsigned i = offset(address, n);
    for (unsigned j = 0; j < n; ++j)
        image[i + j] = (uint8_t)(v >> (8u * j));
}

uint32_t w19_read(uint32_t address, unsigned n)
{
    (void)take(READ, address, n);
    unsigned i = offset(address, n);
    uint32_t v = 0;
    for (unsigned j = 0; j < n; ++j)
        v |= (uint32_t)image[i + j] << (8u * j);
    return v;
}

uint32_t w19_call(uint32_t address, unsigned argc, uint32_t a0,
                  uint32_t a1, uint32_t a2, uint32_t a3)
{
    const struct event *e = take(CALL, address, argc);
    assert(e->a0 == a0 && e->a1 == a1 && e->a2 == a2 && e->a3 == a3);
    return e->reply;
}

void w19_write(uint32_t address, unsigned n, uint32_t v)
{
    (void)address;
    (void)n;
    (void)v;
    assert(0 && "4f8e must not write normal data or device state");
}

void w19_fence(void)
{
    assert(0 && "4f8e has no fence");
}

static uint32_t sample_type(unsigned i)
{
    return i == 0u ? 0u : i == 1u ? 0xffffu : 0x8000u + i;
}

static uint32_t sample_address(unsigned i)
{
    return i == 1u ? UINT32_C(0x3e877ffe) : UINT32_C(0x3e800000) + 32u * i;
}

static void check(unsigned prefix, uint32_t count, uint32_t used)
{
    uint8_t before[sizeof image];
    length = position = 0;
    memset(image, 0, sizeof image);
    pack(0x3e901bd4u, 4, count);
    pack(0x3e901bdcu, 4, UINT32_MAX);
    pack(0x3e901be0u, 4, used);
    /* Exactly one hole if prefix < LIMIT, with nonzero tail and padding. */
    for (unsigned i = 0; i < LIMIT; ++i) {
        uint32_t s = TABLE + 8u * i;
        pack(s, 2, sample_type(i));
        pack(s + 2u, 2, 0xcba9u);
        pack(s + 4u, 4, i == prefix ? 0u : sample_address(i));
    }
    memcpy(before, image, sizeof image);

    add((struct event){.action = READ, .address = 0x3e901be0u, .n = 4});
    add((struct event){CALL, LOG, 4, HEAD, 0x3e800000u, 0x78000u, used, 0xbadc0deu});
    for (unsigned i = 0; i < prefix; ++i) {
        uint32_t s = TABLE + 8u * i;
        add((struct event){.action = READ, .address = s + 4u, .n = 4});
        add((struct event){.action = READ, .address = s, .n = 2});
        add((struct event){CALL, LOG, 4, ROW, i, sample_type(i), sample_address(i),
                           0x80006000u + i});
    }
    if (prefix < LIMIT)
        add((struct event){.action = READ, .address = TABLE + 8u * prefix + 4u, .n = 4});

    assert(npu_diag_4f8e() == (prefix == LIMIT ? 0x80006063u : 0x8401b28cu));
    assert(position == length);
    assert(memcmp(before, image, sizeof image) == 0);
}

int main(void)
{
    check(0, 2, 0);              /* header then zero; don't inspect the tail */
    check(2, 0, 0x21u);          /* raw report isn't bounded by cached count */
    check(99, 100, 0x78000u);     /* zero in the last slot, not a cap exit */
    check(100, 100, 0x78000u);    /* no read beyond the exact table end */
    return 0;
}
