/* Ordinary freestanding RV32 C loops for w26_adapters.S (s1:7).
 * Callers supply valid, disjoint CPU-owned halfword spans. Volatile limits
 * optimization to the loop mechanics, not the width/order of the stores.
 */
#include <stdint.h>

#define W26_LOOP __attribute__((noinline, used, section(".w26.loops")))

W26_LOOP void w26_index16(volatile uint16_t *dst, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i)
        dst[i] = (uint16_t)i;
}

W26_LOOP void w26_clear16(volatile uint16_t *dst, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i)
        dst[i] = 0;
}
