#ifndef W19_MEMFILL_H
#define W19_MEMFILL_H

#include <stdint.h>

/* Functional model of 0x840103aa. dst and the return value are RV32 guest
 * pointers. Write the low byte of value into count consecutive bytes and
 * return dst. A zero count accesses no memory. For a nonzero count the
 * span must be writable ordinary guest RAM, with dst + count representable
 * in uint32_t. This is not an MMIO or native access-trace interface.
 */
uint32_t w19_memfill(uint32_t dst, uint32_t value, uint32_t count);

#endif
