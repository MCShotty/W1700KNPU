/* W26 reference bodies: only the authorized halfword stores, in order.
 * Preconditions: valid aligned, healthy pre-use CPU-owned spans; callers
 * are the native paths in s1, not separate public entries into these loops.
 */
#include <stdint.h>

__attribute__((section(".w26.loop.index"), noinline, used))
void w26_loop_index(volatile uint16_t *base, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i)
        base[i] = (uint16_t)i;
}

__attribute__((section(".w26.loop.zero"), noinline, used))
void w26_loop_zero(volatile uint16_t *base, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i)
        base[i] = 0;
}
