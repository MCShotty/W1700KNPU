/* Hosted W30 scalar model only: no surrounding callbacks, logging, or I/O. */
#include <stdint.h>

volatile uint8_t w30_force_value = 0;

void w30_flag_store(uint32_t value)
{
    w30_force_value = (uint8_t)value;
}

uint32_t w30_flag_read(void)
{
    /* Each call independently loads and zero-extends the same volatile byte. */
    return (uint32_t)w30_force_value;
}

uint32_t w30_band_line(void)
{
    /* Existing diagnostic argument, not a logging operation. */
    return UINT32_C(0x232b);
}
