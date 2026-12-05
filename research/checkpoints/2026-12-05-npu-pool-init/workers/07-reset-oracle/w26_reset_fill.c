/* Ordinary freestanding RV32 C, called only by the private reset route. */
#include <stdint.h>

__attribute__((section(".text.w26_reset_fill")))
volatile uint16_t *w26_reset_index_fill(volatile uint16_t *dst, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i) {
        *dst++ = (uint16_t)i;
    }
    return dst;
}
