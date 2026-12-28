/* SPDX-License-Identifier: GPL-2.0-only */
#include "ppe-command.h"

extern struct npu_bootstrap npu_emulation_bootstrap_state;
extern struct npu_admission npu_emulation_admission_state;
extern struct npu_barrier npu_emulation_barrier_state;
#define REG(address) (*(const volatile uint32_t *)(uintptr_t)(address))

_Static_assert(sizeof(struct npu_ppe_command) == 28, "Linux PPE mailbox layout changed");

/* Only IRQ 8 on the coordinator may enter. The checked image pins both
 * the dispatcher and the two leaf addresses. Pass a private packet to the
 * leaf so a later DMA write cannot change a validated selector or payload. */
uint32_t npu_ppe_dispatch(uint32_t address, uint32_t bytes)
{
    struct npu_admission *a = &npu_emulation_admission_state;
    struct npu_barrier *b = &npu_emulation_barrier_state;
    struct npu_ppe_command p;
    const volatile struct npu_ppe_command *mail =
        (const volatile void *)(uintptr_t)((address & 0x3fffffffu) | 0x40000000u);
    uint32_t callback, result;
    typedef uint32_t (*ppe_handler)(struct npu_ppe_command *);

    if (!npu_ppe_transport(&npu_emulation_bootstrap_state, address, bytes, NPU_PPE_FLAGS) ||
        a->active || a->fault || b->fault ||
        b->request != 1 || REG(0x3e900d40u) != 0x840060a8u)
        return 0;
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
    p = *mail;
    if (!npu_ppe_valid(&p))
        return 0;
    callback = p.selector == NPU_PPE_INIT ? 0x84005ebeu : 0x84005eaeu;
    if (REG(0x3e90012cu + 4u * p.selector) != callback)
        return 0;
    a->active = 1;
    result = ((ppe_handler)(uintptr_t)callback)(&p);
    npu_admission_leave(a, b);
    return result == 1 && !a->fault && !b->fault;
}
