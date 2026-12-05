#include <stdint.h>

/* One fixed firmware-owned byte. There is no caller-supplied destination. */
#ifdef W30_HOSTED
volatile uint8_t w30_force_value;
#else
extern volatile uint8_t w30_force_value;
#endif

uint32_t w30_band_line(void)
{
    return 0x232b;
}

void w30_flag_store(uint32_t value)
{
    w30_force_value = (uint8_t)value;
}

uint32_t w30_flag_read(void)
{
    return w30_force_value;
}
