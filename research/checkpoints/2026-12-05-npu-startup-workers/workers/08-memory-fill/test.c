#include "w19.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

uint32_t w19_memfill(uint32_t dst, uint32_t value, uint32_t count);

enum { GUARD = 32 };
#define CLEAR_BYTES UINT32_C(0x40000)

/* Guest addresses are labels only; writes are confined to this array. */
static uint8_t ram[CLEAR_BYTES + 2u * GUARD];
static struct {
    uint32_t dst, end, input;
    uint32_t middle_begin, middle_end;
    uint32_t seen;
    uint8_t byte;
} model;

static void fail(const char *reason)
{
    fprintf(stderr, "%s: dst=0x%08" PRIx32 " count=%" PRIu32
                    " value=0x%08" PRIx32 " event=%" PRIu32 "\n",
            reason, model.dst, model.end - model.dst, model.input, model.seen);
    exit(EXIT_FAILURE);
}

static uint8_t seed(uint32_t offset)
{
    const uint8_t pattern = (uint8_t)(offset * 73u + 19u);
    return pattern == model.byte ? (uint8_t)(pattern ^ 0x80u) : pattern;
}

static uint32_t expected_count(void)
{
    return (model.middle_begin - model.dst)
         + (model.middle_end - model.middle_begin) / 4u
         + (model.end - model.middle_end);
}

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    const uint32_t head = model.middle_begin - model.dst;
    const uint32_t words = (model.middle_end - model.middle_begin) / 4u;
    const uint32_t index = model.seen;
    uint32_t expected_address;
    unsigned expected_width = 1u;
    const uint32_t byte = model.byte;
    uint32_t expected_value = byte;

    if ((width != 1u && width != 4u) || address < model.dst ||
        address >= model.end || width > model.end - address)
        fail("invalid write width or write outside payload");
    if (index >= expected_count())
        fail("extra write");

    /* Predict just this tuple from its ordinal and the three spans. */
    if (index < head) {
        expected_address = model.middle_begin - 1u - index;
    } else if (index - head < words) {
        expected_address = model.middle_begin + 4u * (index - head);
        expected_width = 4u;
        expected_value = byte | (byte << 8) | (byte << 16) | (byte << 24);
    } else {
        expected_address = model.end - 1u - (index - head - words);
    }
    if (address != expected_address || width != expected_width ||
        value != expected_value) {
        fprintf(stderr, "expected (0x%08" PRIx32 ", %u, 0x%08" PRIx32
                        "), got (0x%08" PRIx32 ", %u, 0x%08" PRIx32 ")\n",
                expected_address, expected_width, expected_value,
                address, width, value);
        fail("write tuple differs");
    }

    /* Apply the actual write in RV32 little-endian byte order. */
    const uint32_t offset = GUARD + (address - model.dst);
    for (unsigned lane = 0; lane < width; ++lane)
        ram[offset + lane] = (uint8_t)(value >> (8u * lane));
    ++model.seen;
}

static void run_case(uint32_t dst, uint32_t count, uint32_t value, uint8_t byte)
{
    const uint32_t extent = count + 2u * GUARD;
    model.dst = dst;
    model.end = dst + count;
    model.input = value;
    model.byte = byte;
    model.seen = 0;

    /* Round the absolute endpoints to find the word interval independently.
     * A short request is one byte span, even if it crosses a boundary.
     */
    model.middle_begin = dst;
    model.middle_end = dst;
    if (count >= 16u) {
        model.middle_begin = ((dst + 15u) / 16u) * 16u;
        model.middle_end = (model.end / 16u) * 16u;
    }

    for (uint32_t i = 0; i < extent; ++i)
        ram[i] = seed(i);
    if (w19_memfill(dst, value, count) != dst)
        fail("wrong returned address");
    if (model.seen != expected_count())
        fail("missing writes");
    for (uint32_t i = 0; i < extent; ++i) {
        if (i < GUARD || i >= GUARD + count) {
            if (ram[i] != seed(i))
                fail("canary changed");
        } else if (ram[i] != byte) {
            fail("wrong final payload byte");
        }
    }
}

int main(void)
{
    static const struct {
        uint32_t input;
        uint8_t byte;
    } projections[] = {
        { UINT32_C(0x00000000), 0x00 },
        { UINT32_C(0x6c00f100), 0x00 },
        { UINT32_C(0x00000001), 0x01 },
        { UINT32_C(0xffffff23), 0x23 },
        { UINT32_C(0x12345680), 0x80 },
        { UINT32_C(0x000000ef), 0xef },
        { UINT32_C(0xdeadbeef), 0xef },
        { UINT32_C(0xffffffff), 0xff },
    };
    const uint32_t base = UINT32_C(0x81234ff0);

    for (uint32_t residue = 0; residue < 16u; ++residue)
        for (uint32_t count = 0; count <= 64u; ++count)
            for (size_t i = 0; i < sizeof projections / sizeof projections[0]; ++i)
                run_case(base + residue, count, projections[i].input,
                         projections[i].byte);

    run_case(base + 15u, 4097u, UINT32_C(0x993fbd5a), 0x5a);
    run_case(base + 2u, 8191u, UINT32_C(0xffffffff), 0xff);
    run_case(base, 4096u, 0u, 0u);

    run_case(UINT32_C(0x3e880000), CLEAR_BYTES, 0u, 0u);
    if (model.seen != UINT32_C(65536))
        fail("256 KiB clear did not issue 65,536 word writes");

    puts("w19_memfill: hosted matrix and 256 KiB clear passed");
    return EXIT_SUCCESS;
}
