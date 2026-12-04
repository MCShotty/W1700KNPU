#ifndef W1700K_FALLBACK_4FF8_H
#define W1700K_FALLBACK_4FF8_H

#include <stdint.h>

/* Isolated model of the ordinary fallback. The caller supplies the stock
 * dynamic type/group pair and well-formed, backed metadata and tables.
 * Returns the raw RV32 a0 word, without dispatcher's conversion. */
uint32_t fallback_4ff8_model(uint32_t type, uint32_t group);

#ifdef W19_HOSTED
/* Local extension for the diagnostic that carries a4. Exactly five args. */
uint32_t w19_4ff8_call5(uint32_t target, uint32_t a0, uint32_t a1,
                      uint32_t a2, uint32_t a3, uint32_t a4);
#endif

#endif
