#include <stdint.h>

_Static_assert(UINTPTR_MAX == UINT32_MAX, "RV32 addresses required");

__attribute__((noinline))
volatile uint16_t *w26_index_fill(volatile uint16_t *slot, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i)
        *slot++ = (uint16_t)i;
    return slot;
}

__attribute__((noinline))
volatile uint16_t *w26_zero_fill(volatile uint16_t *slot, uint32_t count)
{
    while (count--)
        *slot++ = 0;
    return slot;
}
