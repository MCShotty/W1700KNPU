#include <stdint.h>

/* Hosted stand-in for the fixed declaration; ordinary private process RAM. */
volatile uint32_t w31_resident_declaration;

uint32_t w31_read_resident(void)
{
    return w31_resident_declaration;
}
