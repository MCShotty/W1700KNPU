#ifndef W19_AUX_RECYCLE_H
#define W19_AUX_RECYCLE_H

#include <stdint.h>

/* Arguments and results are RV32 register bit patterns. */
uint32_t w19_aux_recycle_4d0e(uint32_t a0);
uint32_t w19_aux_recycle_b074(uint32_t selector, uint32_t a1, uint32_t a2);

#ifdef W19_HOSTED
/* Hosted glue only: s6 supplies memory hooks but not GP or six arguments. */
uint32_t w19_aux_read_gp(void);
uint32_t w19_aux_call6(uint32_t target, uint32_t a0, uint32_t a1,
                      uint32_t a2, uint32_t a3, uint32_t a4, uint32_t a5);
#endif

#endif
