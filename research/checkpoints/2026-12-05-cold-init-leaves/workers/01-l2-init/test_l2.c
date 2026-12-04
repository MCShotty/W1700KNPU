#ifndef W18_HOSTED
#error "Build l2_init.c and test_l2.c with -DW18_HOSTED"
#endif
#include "leaf_io.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do {                                                     \
    if (!(expr)) {                                                           \
        fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #expr); \
        exit(EXIT_FAILURE);                                                  \
    }                                                                        \
} while (0)

enum { GUARD_BYTES = 16, CLEAR_BYTES = 0x40000 };
static unsigned char arena[GUARD_BYTES + CLEAR_BYTES + GUARD_BYTES];
static uint32_t enable_word;
static uint32_t scripted_result;

/* A single cursor is advanced by the actual callbacks, across both APIs. */
static enum { WANT_DIAG, WANT_ENABLE, WANT_CLEAR, DONE } next;

void w18_diag_l2(uint32_t fmt, uint32_t name)
{
    CHECK(next == WANT_DIAG);
    CHECK(fmt == UINT32_C(0x8401c744));
    CHECK(name == UINT32_C(0x8401bf3c));
    CHECK(enable_word == 0);
    next = WANT_ENABLE;
}

void w18_write32(uint32_t a, uint32_t v)
{
    CHECK(next == WANT_ENABLE);
    CHECK(a == UINT32_C(0x1ec0f200));
    CHECK(v == UINT32_C(1));
    enable_word = v;
    next = WANT_CLEAR;
}

uint32_t w18_clear(uint32_t dst, uint32_t value, uint32_t bytes)
{
    CHECK(next == WANT_CLEAR);
    CHECK(enable_word == UINT32_C(1));
    CHECK(dst == UINT32_C(0x3e880000));
    CHECK(value == UINT32_C(0));
    CHECK(bytes == CLEAR_BYTES);

    /* Only the local window is cleared; dst remains an integer token. */
    memset(arena + GUARD_BYTES, (int)value, (size_t)bytes);
    next = DONE;
    return scripted_result;
}

static _Noreturn void unexpected_access(const char *op, uint32_t a)
{
    fprintf(stderr, "test_l2: unexpected %s at 0x%08" PRIx32 "\n", op, a);
    exit(EXIT_FAILURE);
}

uint8_t w18_read8(uint32_t a) { unexpected_access("read8", a); }
uint32_t w18_read32(uint32_t a) { unexpected_access("read32", a); }
void w18_write8(uint32_t a, uint8_t v) { (void)v; unexpected_access("write8", a); }
void w18_write16(uint32_t a, uint16_t v) { (void)v; unexpected_access("write16", a); }

static void run_case(uint32_t result)
{
    volatile uint32_t caller_words[2] = {
        UINT32_C(0x9e8d7c6b), UINT32_C(0x1234abcd)
    };
    memset(arena, 0xb6, GUARD_BYTES);
    memset(arena + GUARD_BYTES, 0xa5, CLEAR_BYTES);
    memset(arena + GUARD_BYTES + CLEAR_BYTES, 0xc3, GUARD_BYTES);
    enable_word = 0;
    scripted_result = result;
    next = WANT_DIAG;

    const uint32_t got = w18_l2_init();

    CHECK(next == DONE);
    CHECK(got == result);
    CHECK(enable_word == UINT32_C(1));
    CHECK(caller_words[0] == UINT32_C(0x9e8d7c6b));
    CHECK(caller_words[1] == UINT32_C(0x1234abcd));
    for (size_t i = 0; i < GUARD_BYTES; ++i) {
        CHECK(arena[i] == 0xb6);
        CHECK(arena[GUARD_BYTES + CLEAR_BYTES + i] == 0xc3);
    }
    for (size_t i = 0; i < CLEAR_BYTES; ++i) {
        CHECK(arena[GUARD_BYTES + i] == 0);
    }
}

int main(void)
{
    run_case(UINT32_C(0x3e880000)); /* Native aligned-clear result. */
    run_case(UINT32_C(0x52fb391d)); /* Stub-only probe of result forwarding. */
    puts("test_l2: OK");
    return EXIT_SUCCESS;
}
