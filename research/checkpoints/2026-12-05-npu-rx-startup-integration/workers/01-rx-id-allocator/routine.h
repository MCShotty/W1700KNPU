#ifndef W1700K_W19_RX_ID_POP_ROUTINE_H
#define W1700K_W19_RX_ID_POP_ROUTINE_H

#include <stdint.h>

/* Raw RV32 a0: sign-extended slot halfword, or UINT32_MAX on empty. */
uint32_t w19_rx_id_pop_4c16(void);

#endif
