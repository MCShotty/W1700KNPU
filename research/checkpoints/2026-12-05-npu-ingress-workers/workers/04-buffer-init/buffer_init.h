#ifndef BUFFER_INIT_H
#define BUFFER_INIT_H

#include <stdint.h>

void buffer_init_4ccc(void);
/* gp represents the incoming RV32 x3; it is not a native a0 argument. */
uint32_t buffer_init_4e76(uint32_t gp);

#endif
