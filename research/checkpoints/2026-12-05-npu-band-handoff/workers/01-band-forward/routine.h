#ifndef W23_BAND_FORWARD_H
#define W23_BAND_FORWARD_H

#include <stdint.h>

/* All addresses are RV32 guest values. Entry assumes the original caller's
 * admission and a configured ring. Returns the native a0, not DMA completion. */
uint32_t w23_band_forward(uint32_t packet, uint32_t length, uint32_t raw_id,
                          uint32_t src_metadata,
                          uint32_t band_output_guest_address);

#endif
