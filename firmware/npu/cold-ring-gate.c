/* SPDX-License-Identifier: GPL-2.0-only */
#include "cold-setup.h"

extern struct npu_admission npu_emulation_admission_state;
extern struct npu_barrier npu_emulation_barrier_state;
extern struct npu_bootstrap npu_emulation_bootstrap_state;
extern struct npu_control_v2_session npu_emulation_control_v2_state;
extern struct npu_cold_setup npu_emulation_cold_setup_state;

/* TX8 r6 matches the two host-adapter queues. The downstream radio
 * descriptor depths remain 512 and 1024, independently of these spans. */
#ifdef W1700K_TX8_R6
#define TX1_HOST_ENTRIES 1024u
#else
#define TX1_HOST_ENTRIES 512u
#endif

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
#ifdef W1700K_TX8_R6
    if (!npu_cold_tx2_register_valid(c) ||
        c->tx2_register != c->endpoint_base + NPU_COLD_TX_REG2 + NPU_COLD_TX_HIF2)
        return 0;
#endif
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
    return i == 0 ? 1024u * 208u : (i == 1 ? TX1_HOST_ENTRIES * 208u : 512u * 24u);
}

LOCAL int valid(const struct ring_set *s)
{
    const struct npu_bootstrap_range *m = &npu_emulation_bootstrap_state.plan.region[NPU_BOOT_REQUEST];
    uint32_t pool = m->base & ~(POOL_BYTES - 1u), mailbox = m->base & ~4095u;
    unsigned i, j;

    if (m->bytes != 256 || m->base < 0x80000000u || m->base > 0xc0000000u - 256u ||
        (m->base & 3u) || m->base - mailbox > 4096u - m->bytes ||
        s->tx_count[0] != 1024 || s->tx_count[1] != TX1_HOST_ENTRIES)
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

#ifdef W1700K_TX8
#include "startup.h"
#include "rro-session.h"

extern struct npu_startup npu_emulation_startup_state;
extern struct npu_rro_session npu_emulation_rro_session_state;
extern uint32_t npu_emulation_masked_state[NPU_ADMISSION_IRQ_WORDS];
extern uint32_t npu_emulation_open(void);

/* Only a first launch from this boot's never-used storage qualifies. Do
 * not use this for restart, a post-STOP epoch, or recycling any buffers. */
LOCAL int first_setup(void)
{
    const struct npu_cold_setup *c = &npu_emulation_cold_setup_state;
    const struct npu_rro_session *r = &npu_emulation_rro_session_state;
    const struct npu_control_v2_session *v = &npu_emulation_control_v2_state;
    struct npu_startup *startup = &npu_emulation_startup_state;
    const struct npu_barrier *b = &npu_emulation_barrier_state;

    if (c->inode_steps != NPU_COLD_INODE_STAGES || !bound() ||
        c->completed != NPU_COLD_COMPLETED_MASK || c->rx_event_steps != 3 ||
        c->descriptor_gets != NPU_COLD_DESCRIPTOR_STEPS ||
        c->txbuf_steps != NPU_COLD_TXBUF_STEPS || c->txbuf_enrolled != NPU_COLD_TXBUF_RECORDS ||
        c->pcie_tail_steps != NPU_COLD_PCIE_TAIL_STAGES || !c->sequence ||
        c->command.header != 0x17 || c->command.api != NPU_COLD_INODE_API ||
        c->command.value || c->sequence > v->last_sequence ||
        r->magic != NPU_RRO_SESSION_MAGIC || r->plan.profile != NPU_RRO_V3 ||
        r->plan.identity.boot_lo != v->boot_lo || r->plan.identity.boot_hi != v->boot_hi ||
        r->plan.identity.nonce_lo != v->nonce_lo || r->plan.identity.nonce_hi != v->nonce_hi ||
        r->plan.identity.epoch != 1 || r->owner.phase != NPU_RRO_LIVE ||
        !npu_rro_session_cold_ready(r) || LOAD(&b->request) != 1 ||
        !LOAD(&npu_emulation_admission_state.closed) || MMIO(0x3e904708u))
        return 0;
    for (unsigned i = 0; i < NPU_BARRIER_WORKERS; ++i)
        if (LOAD(&b->parked[i]) != 1 || npu_startup_poll(startup, i) != NPU_STARTUP_CONTINUE)
            return 0;
    for (unsigned i = 0; i < NPU_BARRIER_DOMAINS; ++i)
        if (LOAD(&b->drained[i]))
            return 0;
    for (unsigned i = 0; i < NPU_ADMISSION_IRQ_WORDS; ++i)
        if (LOAD(&npu_emulation_admission_state.deferred[i]) || LOAD(&npu_emulation_masked_state[i]))
            return 0;
    return 1;
}

static int intersects(uint32_t a, uint32_t n, uint32_t b, uint32_t m)
{
    /* The NPU maps the low 30 bits. Reject aliases and wrapped spans. */
    a &= 0x3fffffffu;
    b &= 0x3fffffffu;
    return !m || m > 0x40000000u - b || (a < b + m && b < a + n);
}

/* Check the host bases against all previously retained spans. The pool
 * window alone cannot tell a descriptor ring from an RRO data block. */
LOCAL int separate(const struct ring_set *s)
{
    const struct npu_rro_session *r = &npu_emulation_rro_session_state;
    const struct npu_rro_plan *p = &r->plan;
    for (unsigned i = 0; i < 4; ++i) {
        uint32_t a = s->base[i], n = ring_bytes(i);
        for (unsigned j = 0; j < 8; ++j)
            if (intersects(a, n, p->mailbox[j].address, p->mailbox[j].bytes))
                return 0;
        for (unsigned j = 0; j < 6; ++j)
            if (intersects(a, n, p->tx[j].address, p->tx[j].bytes) ||
                intersects(a, n, p->native[j].address, p->native[j].bytes))
                return 0;
        if (intersects(a, n, p->rx_event.address, p->rx_event.bytes))
            return 0;
        for (unsigned j = 0; j < NPU_RRO_MAX_EXTENTS; ++j) {
            const struct npu_rro_extent *x = &r->owner.extents[j];
            if (x->dma_hi || intersects(a, n, x->dma_lo, x->bytes))
                return 0;
        }
    }
    return 1;
}

/* Hart zero, interrupts excluded. The startup descriptor rejects warm
 * entry. This one-time transition never records a drain or grants reuse.
 * Worker adapters must still reload their own caches and acknowledge. */
LOCAL int first_release(struct npu_barrier *b, const struct ring_set *s)
{
    if (LOAD(&b->prepared) || LOAD(&b->armed) || LOAD(&b->released) ||
        !npu_barrier_workers_parked(b, 1) || !separate(s) ||
        *(volatile uint8_t *)(uintptr_t)0x3e90472cu)
        return 0;
    for (unsigned i = 0; i < NPU_BARRIER_WORKERS; ++i)
        if (LOAD(&b->ready[i]))
            return 0;
    publish(s);
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
    __atomic_store_n(&b->prepared, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&b->released, 1, __ATOMIC_RELEASE);
    return 1;
}
#endif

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
#ifdef W1700K_TX8
        if (epoch != 1 || action == NPU_BARRIER_FAULT)
            goto fault;
        if (!cached) {
            if (action != NPU_BARRIER_PARK || LOAD(&b->released) || LOAD(&b->armed))
                goto fault;
            if (!first_setup())
                goto window;
            sample(&saved);
            sample(&confirmed);
            if (!valid(&saved) || !same(&confirmed, &saved))
                goto window;
            if (!first_release(b, &saved))
                goto fault;
            cached = epoch;
        } else {
            if (!first_setup() || LOAD(&b->released) != epoch || LOAD(&b->prepared) != epoch)
                goto fault;
            sample(&observed);
            if (!same(&saved, &observed))
                goto fault;
            if (action == NPU_BARRIER_REFRESH)
                npu_admission_idle(a, b);
            if (!npu_barrier_arm(b, epoch))
                goto window;
            if (!npu_emulation_open() || npu_barrier_poll(b, 0, &epoch) != NPU_BARRIER_RUN)
                goto fault;
            __asm__ volatile ("csrw mstatus, %0" :: "r"(status) : "memory");
            return 0;
        }
#else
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
#endif
        goto window;
fault:
        npu_admission_fail(a, b);
window:
        irq_window(status);
    }
}
