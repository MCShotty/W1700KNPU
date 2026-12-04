#ifndef W19_RING_LOOKUP_H
#define W19_RING_LOOKUP_H

#include <stdint.h>

/* Standalone model of 0x8400fab2: inputs a0/a1/a2, result a0. */
uint32_t w19_ring_lookup(uint32_t base, uint32_t wifi_case,
                         uint32_t wifi_subcase);

#endif
