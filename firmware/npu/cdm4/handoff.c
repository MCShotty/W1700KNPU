/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdint.h>
#include "airoha_tx8_cdm4.h"

/* The native call succeeded, but the handoff cannot be attributed. Do
 * not charge a packet. Finish the write interval even on rejection.
 */
uint32_t tx8_cdm4_rejected(uint32_t invalid, volatile uint32_t *version, uint32_t next)
{
    volatile struct tx8_dl_header *ctrl = (void *)(0x3e900000u + TX8_DL_CONTROL);

    if (invalid)
        ++ctrl->invalid;
    else
        ++ctrl->changed;
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
    *version = next;
    return 0;
}
