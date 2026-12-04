#ifndef W19_ID_RING_H
#define W19_ID_RING_H

#include <stdint.h>

/* Native 0x8400a3bc. The selected lookup supplies a writable, halfword-aligned
 * 16 KiB ring. Return the RV32 address immediately after its last entry. */
uint32_t w19_id_ring_init(void);

#endif
