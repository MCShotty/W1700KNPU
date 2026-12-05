#ifndef W1700K_OUTER_SERVICE_H
#define W1700K_OUTER_SERVICE_H

#include <stdint.h>
uint32_t w24_rx_service(uint32_t ring, uint32_t budget);
uint32_t native_pop_id(void);
void native_put_id(uint16_t id);
void native_empty_diag(uint32_t code);
uint32_t w23_band_forward(uint32_t packet, uint32_t length, uint32_t raw_id,
                          uint32_t src_metadata, uint32_t band_output_guest_address);
uint32_t w23_band_publish(uint32_t band, uint32_t credits);

#endif
