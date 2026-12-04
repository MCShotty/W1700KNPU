#ifndef W19_SECONDARY_POP_ROUTINE_H
#define W19_SECONDARY_POP_ROUTINE_H

#include <stdint.h>

/* Reconstructs 0x84004d80. An occupied slot can also yield -1. */
int32_t w19_secondary_pop(void);

#ifdef W19_HOSTED
/* Supplied by the test or host harness: current guest gp, not a host pointer. */
uint32_t gp(void);
#endif

#endif
