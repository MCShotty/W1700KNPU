/* SPDX-License-Identifier: GPL-2.0-only */
#include "cold-setup.h"

extern struct npu_admission npu_emulation_admission_state;
extern struct npu_barrier npu_emulation_barrier_state;
extern struct npu_bootstrap npu_emulation_bootstrap_state;
extern struct npu_control_v2_session npu_emulation_control_v2_state;
extern struct npu_cold_setup npu_emulation_cold_setup_state;

#define ENTRY __attribute__((section(".cold_ring_entry")))
#define LOCAL static __attribute__((section(".cold_ring_text"), noinline))
#define MMIO(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define LOAD(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define POOL_BYTES (16u << 20)
#define ENDPOINT (NPU_COLD_ENDPOINT_BASE | NPU_COLD_ENDPOINT_BYTES)

struct ring_set {
    uint32_t base[4], tx_count[2];
};

LOCAL int same(const struct ring_set *a, const struct ring_set *b)
{
    unsigned i;
    for (i = 0; i < 4; ++i)
        if (a->base[i] != b->base[i])
            return 0;
    return a->tx_count[0] == b->tx_count[0] && a->tx_count[1] == b->tx_count[1];
}

LOCAL void sample(struct ring_set *r)
{
    r->base[0] = MMIO(0x1ec0d0a0u);
    r->base[1] = MMIO(0x1ec0d0b0u);
    r->base[2] = MMIO(0x1ec0d180u);
    r->base[3] = MMIO(0x1ec0d190u);
    r->tx_count[0] = MMIO(0x1ec0d0a4u);
    r->tx_count[1] = MMIO(0x1ec0d0b4u);
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
}

LOCAL int bound(void)
{
    const struct npu_bootstrap *boot = &npu_emulation_bootstrap_state;
    const struct npu_control_v2_session *v = &npu_emulation_control_v2_state;
    const struct npu_cold_setup *c = &npu_emulation_cold_setup_state;
    const struct npu_admission *a = &npu_emulation_admission_state;
    return boot->magic == NPU_BOOTSTRAP_MAGIC && !boot->failed && !boot->inflight &&
           boot->step == NPU_BOOTSTRAP_STEPS && !c->failed && !c->inflight &&
           (c->completed & ENDPOINT) == ENDPOINT && npu_cold_endpoint_valid(c->endpoint_base, c->endpoint_bytes) &&
           (v->boot_lo || v->boot_hi) && (v->nonce_lo || v->nonce_hi) &&
           v->boot_lo == c->boot_lo && v->boot_hi == c->boot_hi &&
           v->nonce_lo == c->nonce_lo && v->nonce_hi == c->nonce_hi &&
           a->nonce_lo == v->nonce_lo && a->nonce_hi == v->nonce_hi;
}

LOCAL uint32_t ring_bytes(unsigned i)
{
    return i == 0 ? 1024u * 208u : (i == 1 ? 512u * 208u : 512u * 24u);
}

LOCAL int valid(const struct ring_set *s)
{
    const struct npu_bootstrap_range *m = &npu_emulation_bootstrap_state.plan.region[NPU_BOOT_REQUEST];
    uint32_t pool = m->base & ~(POOL_BYTES - 1u), mailbox = m->base & ~4095u;
    unsigned i, j;

    if (m->bytes != 256 || m->base < 0x80000000u || m->base > 0xc0000000u - 256u ||
        (m->base & 3u) || m->base - mailbox > 4096u - m->bytes ||
        s->tx_count[0] != 1024 || s->tx_count[1] != 512)
        return 0;
    for (i = 0; i < 4; ++i) {
        uint32_t a = s->base[i], n = ring_bytes(i);
        if ((a & 4095u) || a < pool || a - pool > POOL_BYTES - n ||
            (a < mailbox + 4096u && mailbox < a + n))
            return 0;
        for (j = 0; j < i; ++j)
            if (a < s->base[j] + ring_bytes(j) && s->base[j] < a + n)
                return 0;
    }
    return 1;
}

LOCAL void publish(const struct ring_set *r)
{
    /* The native function caches four uncached aliases and both TX counts.
     * Publish the byte it uses as "installed" after *all* six values. */
    MMIO(0x3e904718u) = (r->base[0] & 0x3fffffffu) | 0x40000000u;
    MMIO(0x3e904714u) = (r->base[1] & 0x3fffffffu) | 0x40000000u;
    MMIO(0x3e904710u) = (r->base[2] & 0x3fffffffu) | 0x40000000u;
    MMIO(0x3e90470cu) = (r->base[3] & 0x3fffffffu) | 0x40000000u;
    MMIO(0x3e904728u) = r->tx_count[0];
    MMIO(0x3e904724u) = r->tx_count[1];
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
    *(volatile uint8_t *)(uintptr_t)0x3e90472cu = 1;
}

LOCAL void irq_window(uint32_t status)
{
    __asm__ volatile ("csrw mstatus, %0\n"
                      ".global w1700k_cold_ring_irq_window\n"
                      "w1700k_cold_ring_irq_window: nop" :: "r"(status) : "memory");
}

ENTRY int w1700k_cold_ring_gate(void)
{
    struct npu_admission *a = &npu_emulation_admission_state;
    struct npu_barrier *b = &npu_emulation_barrier_state;
    struct ring_set saved, observed, confirmed;
    uint32_t cached = 0;
    for (;;) {
        uint32_t status, epoch;
        enum npu_barrier_action action;
        __asm__ volatile ("csrrci %0, mstatus, 8" : "=r"(status) :: "memory");
        if (LOAD(&a->active) || LOAD(&a->fault) || LOAD(&b->fault))
            goto window;
        if (!LOAD(&a->closed) && (!cached || LOAD(&b->request) != cached ||
            LOAD(&b->released) != cached || LOAD(&b->armed) != cached))
            goto fault;
        action = npu_barrier_poll(b, 0, &epoch);
        if (action == NPU_BARRIER_REFRESH) {
            if (!LOAD(&a->closed) || !bound())
                goto window;
            sample(&observed);
            sample(&confirmed);
            if (cached == epoch && (!same(&observed, &saved) || !same(&confirmed, &saved)))
                goto fault;
            if (!valid(&observed) || !same(&observed, &confirmed))
                goto window;
            if (cached != epoch) {
                saved = observed;
                publish(&saved);
                cached = epoch;
            }
            /* Handles outstanding deferred sources before setting our READY. */
            npu_admission_idle(a, b);
        } else if (action == NPU_BARRIER_RUN) {
            if (cached != epoch || !bound())
                goto fault;
            sample(&observed);
            if (!same(&saved, &observed))
                goto fault;
            __asm__ volatile ("csrw mstatus, %0" :: "r"(status) : "memory");
            return 0;
        }
        goto window;
fault:
        npu_admission_fail(a, b);
window:
        irq_window(status);
    }
}
