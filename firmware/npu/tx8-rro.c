/* SPDX-License-Identifier: GPL-2.0-only */
/* Build the pinned session core exactly once. TX8 shares its private wire
 * operations and error handling without changing the TX7/Linux source. */
#include "rro-session.c"
#include "tx8-guard.h"

extern struct npu_rro_session npu_emulation_rro_session_state;
extern struct npu_bootstrap npu_emulation_bootstrap_state;

/* Only the coordinator's IRQ8 handler can enter. This is a per-BA slot
 * signature reset. It neither recycles the slot nor restarts the engine. */
struct live_slot {
    uint32_t session, generation, ticket, sequence;
    uint32_t table, base, start, slot;
};

static int running(uint32_t active)
{
    const struct npu_admission *a = &npu_emulation_admission_state;
    const struct npu_barrier *b = &npu_emulation_barrier_state;
    const struct npu_rro_session *s = &npu_emulation_rro_session_state;
    const struct npu_rro_identity *id = &s->plan.identity;
    const struct npu_control_v2_session *v = &npu_emulation_control_v2_state;
    const struct npu_cold_setup *c = &npu_emulation_cold_setup_state;
    const struct npu_bootstrap *boot = &npu_emulation_bootstrap_state;
    uint32_t status;

    __asm__ volatile ("csrr %0, mstatus" : "=r"(status) :: "memory");
    if (status & 8u || a->active != active || a->closed || a->fault ||
        s->inflight != active || s->magic != NPU_RRO_SESSION_MAGIC || s->error ||
        s->owner.magic != NPU_RRO_MAGIC || s->owner.phase != NPU_RRO_LIVE ||
        load(&s->owner.error) || s->owner.cpu_joined || s->owner.retirement_ticket ||
        !s->owner.hardware_exposed || s->owner.allocated != NPU_RRO_MAX_EXTENTS ||
        s->owner.confirmed != NPU_RRO_PUBLICATIONS || s->plan.profile != NPU_RRO_V3 ||
        id->epoch != 1 || !(v->boot_lo || v->boot_hi) || !(v->nonce_lo || v->nonce_hi) ||
        id->boot_lo != v->boot_lo || id->boot_hi != v->boot_hi ||
        id->nonce_lo != v->nonce_lo || id->nonce_hi != v->nonce_hi ||
        a->nonce_lo != v->nonce_lo || a->nonce_hi != v->nonce_hi ||
        c->boot_lo != v->boot_lo || c->boot_hi != v->boot_hi ||
        c->nonce_lo != v->nonce_lo || c->nonce_hi != v->nonce_hi ||
        boot->magic != NPU_BOOTSTRAP_MAGIC || boot->failed || boot->inflight ||
        boot->step != NPU_BOOTSTRAP_STEPS || boot->retained_mask != 0x1eu ||
        c->failed || c->inflight || !c->sequence || c->sequence > v->last_sequence ||
        c->completed != NPU_COLD_COMPLETED_MASK || c->inode_steps != NPU_COLD_INODE_STAGES ||
        c->pcie_tail_steps != NPU_COLD_PCIE_TAIL_STAGES || c->rx_event_steps != 3 ||
        c->descriptor_gets != NPU_COLD_DESCRIPTOR_STEPS || c->txbuf_steps != NPU_COLD_TXBUF_STEPS ||
        load(&b->fault) || load(&b->request) != 1 || load(&b->prepared) != 1 ||
        load(&b->released) != 1 || load(&b->armed) != 1 ||
        *(const volatile uint32_t *)(uintptr_t)0x3e904708u != 1)
        return 0;
    for (unsigned i = 0; i < NPU_BARRIER_WORKERS; ++i)
        if (load(&b->ready[i]) != 1 || load(&b->parked[i]) != 1)
            return 0;
    for (unsigned i = 0; i < NPU_BARRIER_DOMAINS; ++i)
        if (load(&b->drained[i]) || load(&s->owner.drained[i]))
            return 0;
    for (unsigned i = 0; i < NPU_ADMISSION_IRQ_WORDS; ++i)
        if (a->deferred[i])
            return 0;
    return 1;
}

static int bound_slot(const struct live_slot *x)
{
    const struct npu_rro_session *s = &npu_emulation_rro_session_state;
    const struct npu_rro_reset *r = &s->owner.resets[x->session];
    return running(1) && s->sequence == x->sequence &&
           npu_emulation_control_v2_state.last_sequence == x->sequence &&
           r->phase == NPU_RRO_RESET_NPU_POSSIBLE && r->generation == x->generation &&
           r->ticket == x->ticket && r->request_generation == x->generation &&
           s->owner.extents[x->slot].dma_lo == x->base && !s->owner.extents[x->slot].dma_hi;
}

static int signature(const struct live_slot *x, uint32_t address, uint32_t bytes)
{
    return bytes == 1 && address >= x->start &&
           address - x->start < NPU_RRO_SESSION_BYTES && (address & 7u) == 7u;
}

static int live_read(void *opaque, uint32_t address, uint32_t bytes, uint32_t *value)
{
    const struct live_slot *x = opaque;

    if (!bound_slot(x) || !value)
        return 0;
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
    if (bytes == 4 && address == x->table)
        *value = *(const volatile uint32_t *)(uintptr_t)address;
    else if (signature(x, address, bytes))
        *value = *(const volatile uint8_t *)(uintptr_t)address;
    else
        return 0;
    return 1;
}

static int live_write(void *opaque, uint32_t address, uint32_t bytes, uint32_t value)
{
    const struct live_slot *x = opaque;

    if (!bound_slot(x) || !signature(x, address, bytes) || value != 0xffu ||
        *(const volatile uint32_t *)(uintptr_t)x->table !=
            ((x->base & 0x3fffffffu) | 0x40000000u))
        return 0;
    *(volatile uint8_t *)(uintptr_t)address = 0xff;
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
    return 1;
}

static int expected_reset(const struct npu_rro_lifetime *s, const struct npu_rro_wire_message *m)
{
    const struct npu_rro_reset *r = &s->resets[m->session];
    if (r->generation != m->generation)
        return 0;
    if (m->operation == NPU_RRO_WIRE_RESET_NPU)
        return r->phase == NPU_RRO_RESET_IDLE && m->generation == 1 &&
               s->last_ticket < UINT32_MAX - 1 && m->ticket == s->last_ticket + 1;
    if (r->ticket != m->ticket || r->request_generation != m->generation)
        return 0;
    return m->operation == NPU_RRO_WIRE_MCU_BEGIN ?
        r->phase == NPU_RRO_RESET_NPU_CONFIRMED : r->phase == NPU_RRO_RESET_MCU_POSSIBLE;
}

/* See mt7996_npu_rro_reset_work. The driver admits one reset per
 * write-once BA association. An MCU ACK cannot prove a new BA lifetime. */
int npu_tx8_live_reset(void *packet, uint32_t bytes)
{
    struct npu_rro_session *s = &npu_emulation_rro_session_state;
    struct npu_control_v2_session *v = &npu_emulation_control_v2_state;
    struct npu_admission *a = &npu_emulation_admission_state;
    struct npu_barrier *b = &npu_emulation_barrier_state;
    struct npu_rro_wire_message m;
    struct live_slot x;
    struct npu_rro_native_context io = {live_read, live_write, &x};
    uint32_t status;

    if (npu_rro_wire_decode(&m, packet, bytes, 0))
        return 0;
    if (m.operation < NPU_RRO_WIRE_RESET_NPU || m.operation > NPU_RRO_WIRE_MCU_COMPLETE ||
        m.session >= NPU_RRO_SESSIONS)
        status = NPU_RRO_WIRE_BAD_MESSAGE;
    else if (!equal(&m.plan, &s->plan, sizeof(struct npu_rro_identity) + 4))
        status = NPU_RRO_WIRE_BAD_IDENTITY;
    else if (v->last_sequence == UINT32_MAX || m.sequence != v->last_sequence + 1)
        status = NPU_RRO_WIRE_REPLAY;
    else if (!running(0) || !plan_matches(&s->plan, &npu_emulation_bootstrap_state,
                 &npu_emulation_cold_setup_state) || !expected_reset(&s->owner, &m))
        status = NPU_RRO_WIRE_STATE;
    else {
        const int special = m.session == NPU_RRO_SESSIONS - 1;
        x.session = m.session;
        x.generation = m.generation;
        x.ticket = m.ticket;
        x.sequence = m.sequence;
        x.slot = special ? NPU_RRO_MAX_EXTENTS - 1 : 2 + m.session / 8;
        x.base = s->owner.extents[x.slot].dma_lo;
        x.table = special ? NPU_RRO_NATIVE_SESSION_TABLE :
                  NPU_RRO_NATIVE_BLOCK_TABLE + (m.session / 8) * 4;
        x.start = ((x.base & 0x3fffffffu) | 0x40000000u) +
                  (special ? 0 : (m.session % 8) * NPU_RRO_SESSION_BYTES);
        s->sequence = v->last_sequence = m.sequence;
        s->inflight = a->active = 1;
        status = operation(s, &m, &io);
        if (status || !running(1) || s->sequence != x.sequence || v->last_sequence != x.sequence)
            status = fail(s, a, b, status ? status : NPU_RRO_WIRE_STATE);
        else
            s->inflight = a->active = 0;
    }
    return npu_rro_wire_reply(packet, bytes, status) == NPU_RRO_WIRE_OK;
}
