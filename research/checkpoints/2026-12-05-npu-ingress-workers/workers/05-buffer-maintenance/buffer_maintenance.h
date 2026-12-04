#ifndef BUFFER_MAINTENANCE_H
#define BUFFER_MAINTENANCE_H

#include <stdint.h>

/* Native entry arguments; results expose the observed return register a0. */
uint32_t bm_4b96(uint32_t a0);
uint32_t bm_4e1c(void);

#ifdef W19_HOSTED
/* Out-of-band model for the RV32 gp register, not a worker argument. */
uint32_t bm_host_gp(void);
#endif

#endif
