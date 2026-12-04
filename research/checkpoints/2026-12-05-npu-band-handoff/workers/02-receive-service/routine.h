#ifndef W23_RX_SERVICE_H
#define W23_RX_SERVICE_H

#include <stdint.h>

/* Ordinary service for an already-admitted, well-formed RX ring (0 or 1).
 * Returns 1 if it wrote the RX index, otherwise 0. */
uint32_t w23_rx_service(uint32_t ring, uint32_t budget);

#ifdef W19_HOSTED
/* The modeled CPU's gp value, not a host pointer. */
uint32_t w23_host_gp(void);

/* Hosted equivalent of f1ea. metadata_addr stays in guest address space.
 * band_out is the service's own byte: write it synchronously, do not retain
 * it. Return the raw a0 result (UINT32_MAX is native -1). */
uint32_t w23_host_band_handoff(uint32_t old_buffer, uint32_t length,
                              int32_t old_id, uint32_t metadata_addr,
                              uint8_t *band_out);
#endif

#endif
