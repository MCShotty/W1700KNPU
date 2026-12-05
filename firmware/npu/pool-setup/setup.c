#include <stdint.h>
#include "w19.h"

static inline void descriptor(uint32_t address, uint32_t selector)
{
    w19_write(address, 4, selector);
    w19_write(address + 4, 4, 0);
}

void w28_descriptors(void)
{
    descriptor(0x3e901b9cu, 28);
    descriptor(0x3e901ba8u, 29);
    descriptor(0x3e901bb8u, 19);
    descriptor(0x3e901bc4u, 20);
}

void w28_pointer(uint32_t cell, uint32_t value)
{
    w19_write(cell, 4, value);
}

void w28_clear_small(uint32_t gp)
{
    w19_write(0x3e901ba4u, 2, 0);
    w19_write(gp + 0x7d8u, 2, 0);
}

void w28_finish(uint32_t gp, uint32_t pointer)
{
    w19_write(0x3e901bc0u, 4, pointer);
    w19_write(0x3e901bb4u, 2, 0);
    w19_write(gp + 0x7ecu, 2, 0);
}
