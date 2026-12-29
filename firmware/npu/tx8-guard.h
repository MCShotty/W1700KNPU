/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef W1700K_TX8_GUARD_H
#define W1700K_TX8_GUARD_H

#include "cold-setup.h"

extern struct npu_admission npu_emulation_admission_state;
extern struct npu_barrier npu_emulation_barrier_state;
extern struct npu_cold_setup npu_emulation_cold_setup_state;
extern struct npu_control_v2_session npu_emulation_control_v2_state;

/* Called only inside a single hart-0 constructor. Check the live lease
 * before every store and publication. A different command, an interrupt
 * window or a release invalidates the transaction. No cross-call cache. */
static inline int tx8_exclusive(void)
{
    const volatile struct npu_admission *a = &npu_emulation_admission_state;
    const volatile struct npu_barrier *b = &npu_emulation_barrier_state;
    const volatile struct npu_cold_setup *s = &npu_emulation_cold_setup_state;
    const volatile struct npu_control_v2_session *v = &npu_emulation_control_v2_state;
    uint32_t status;

    __asm__ volatile ("csrr %0, mstatus" : "=r"(status) :: "memory");
    return !(status & 8) && a->closed == 1 && a->active == 1 && !a->fault &&
           b->request == 1 && !b->fault && !b->prepared && !b->released && !b->armed &&
           !s->failed && s->inflight == 1 && s->sequence && s->sequence == v->last_sequence &&
           s->boot_lo == v->boot_lo && s->boot_hi == v->boot_hi &&
           s->nonce_lo == v->nonce_lo && s->nonce_hi == v->nonce_hi &&
           a->nonce_lo == v->nonce_lo && a->nonce_hi == v->nonce_hi;
}

/* All the uses below compare naturally aligned, whole-word snapshots. */
typedef uint32_t tx8_word __attribute__((may_alias));
static inline int tx8_equal(const void *left, const void *right, uint32_t n)
{
    const volatile tx8_word *a = left, *b = right;

    if (((uintptr_t)left | (uintptr_t)right | n) & 3u)
        return 0;
    for (uint32_t i = 0; i < n / 4; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

#endif
