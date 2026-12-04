#ifndef W19_AUX_8F6E_H
#define W19_AUX_8F6E_H

#include <stdint.h>

/* Offline model, not a native IRQ ABI declaration. entry_a0 is incoming
 * register state (not a semantic handler parameter). Return outgoing a0.
 */
uint32_t w19_aux_service_8f6e(uint32_t entry_a0);

#endif
