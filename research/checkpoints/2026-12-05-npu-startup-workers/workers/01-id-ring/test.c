#if !defined(W19_HOSTED) || defined(NDEBUG)
#error "Build the hosted test with -DW19_HOSTED and assertions enabled"
#endif

#include "id_ring.h"
#include "w19.h"

#include <assert.h>
#include <string.h>

#define ID_COUNT 8192u
#define TABLE_BYTES (2u * ID_COUNT)
#define L2_START UINT32_C(0x3e880000)
#define STATE_START UINT32_C(0x3e901000)
#define CAPTURE UINT32_C(0x3e904634)
#define MARKER_0 UINT32_C(0x3e903950)
#define MARKER_1 UINT32_C(0x3e901f40)
#define CANARY 0xa5u

/* Disjoint synthetic ranges. The second base is only halfword-aligned. */
static const uint32_t bases[] = { UINT32_C(0x3e880040), UINT32_C(0x3e885002) };
static uint8_t l2[0xa000];
static uint8_t state[0x4000];
static uint32_t lookup_base;
static unsigned step;

uint32_t w19_call(uint32_t address, unsigned argc, uint32_t a0, uint32_t a1,
                  uint32_t a2, uint32_t a3)
{
    assert(step == 0u);
    assert(address == UINT32_C(0x84005200));
    assert(argc == 1u && a0 == UINT32_C(0x106));
    assert(a1 == 0u && a2 == 0u && a3 == 0u); /* Wrapper padding only. */
    ++step;
    return lookup_base;
}

/* Translate checked target addresses to ordinary host byte arrays. */
static uint8_t *map_write(uint32_t address, unsigned width)
{
    if (address >= L2_START && address - L2_START <= sizeof l2 - width)
        return l2 + (address - L2_START);
    assert(address >= STATE_START && address - STATE_START <= sizeof state - width);
    return state + (address - STATE_START);
}

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    assert(step >= 1u && step < ID_COUNT + 4u);
    if (step == 1u) {
        assert(address == CAPTURE && width == 4u && value == lookup_base);
    } else if (step < ID_COUNT + 2u) {
        const uint32_t id = step - 2u;
        assert(address == lookup_base + 2u * id && width == 2u && value == id);
    } else if (step == ID_COUNT + 2u) {
        assert(address == MARKER_0 && width == 2u && value == 0u);
    } else {
        assert(address == MARKER_1 && width == 2u && value == 0u);
    }

    uint8_t *dst = map_write(address, width);
    for (unsigned i = 0; i < width; ++i)
        dst[i] = (uint8_t)(value >> (8u * i));
    ++step;
}

/* Compare every byte, including canaries on both sides of each table. */
static void check_l2(unsigned latest)
{
    for (uint32_t i = 0; i < sizeof l2; ++i) {
        const uint32_t address = L2_START + i;
        uint8_t expected = CANARY;
        for (unsigned slot = 0; slot <= latest; ++slot) {
            if (address >= bases[slot] && address < bases[slot] + TABLE_BYTES) {
                const uint32_t offset = address - bases[slot];
                const uint32_t id = offset / 2u;
                expected = (uint8_t)((offset & 1u) ? id >> 8 : id);
                break;
            }
        }
        assert(l2[i] == expected);
    }
}

static void check_state(uint32_t base)
{
    for (uint32_t i = 0; i < sizeof state; ++i) {
        const uint32_t address = STATE_START + i;
        uint8_t expected = CANARY;
        if (address >= CAPTURE && address < CAPTURE + 4u)
            expected = (uint8_t)(base >> (8u * (address - CAPTURE)));
        else if (address == MARKER_0 || address == MARKER_0 + 1u ||
                 address == MARKER_1 || address == MARKER_1 + 1u)
            expected = 0;
        assert(state[i] == expected);
    }
}

int main(void)
{
    memset(l2, CANARY, sizeof l2);
    for (unsigned run = 0; run < sizeof bases / sizeof bases[0]; ++run) {
        lookup_base = bases[run];
        step = 0;
        memset(state, CANARY, sizeof state);

        const uint32_t end = w19_id_ring_init();
        assert(end == lookup_base + TABLE_BYTES);
        assert(step == ID_COUNT + 4u); /* Call, capture, all entries, two resets. */
        check_l2(run); /* Retain and re-check the first ring on the second run. */
        check_state(lookup_base);
    }
    return 0;
}
