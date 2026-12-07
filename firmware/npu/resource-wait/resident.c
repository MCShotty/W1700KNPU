#include <stdint.h>

/* Read the fixed CPU declaration itself, never the location described by its value. */
#ifdef W31_HOSTED
volatile uint32_t w31_resident_declaration;
#else
extern const volatile uint32_t w31_resident_declaration;
#endif

uint32_t w31_read_resident(void)
{
    return w31_resident_declaration;
}
