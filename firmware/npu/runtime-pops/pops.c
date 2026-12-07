#include <stdint.h>

#ifdef W34_HOSTED
struct w34_hosted_env {
    uint32_t hart;
    uint32_t lock_id;
    uint32_t lock_acquire_addr;
    uint32_t lock_acquire_val;
    uint32_t lock_poll_addr;
    uint32_t lock_release_addr;
    uint32_t lock_release_val;
    /* Primary ring */
    uint16_t pri_head;
    uint16_t pri_tail;
    uint32_t pri_limit;
    uint32_t pri_pop_total;
    int16_t *pri_table;
    uint32_t pri_stats_pop;
    uint32_t pri_stats_empty;
    /* Secondary ring */
    uint16_t sec_head;
    uint16_t sec_tail;
    uint32_t sec_pop_total;
    int16_t *sec_table;
    uint32_t sec_stats_pop;
    uint32_t sec_stats_empty;
    int has_stats;
};

int32_t w34_hosted_primary_pop(struct w34_hosted_env *e)
{
    uint32_t lock_off = (e->lock_id << 2) & 0x7cu;
    uint32_t owner = (e->hart << 8) & 0xffffu;
    e->lock_acquire_addr = 0x1ec03180u | lock_off;
    e->lock_acquire_val = owner | 0x40u;
    e->lock_poll_addr = 0x1ec03000u | lock_off;

    uint32_t head = e->pri_head;
    uint32_t next = (head + 1u) & 0xffffu;
    if (next == e->pri_limit)
        next = 0u;

    int32_t result;
    if (e->pri_tail == next) {
        if (e->has_stats)
            e->pri_stats_empty += 1u;
        result = -1;
    } else {
        e->pri_pop_total += 1u;
        if (e->has_stats)
            e->pri_stats_pop += 1u;
        result = (int32_t)e->pri_table[head];
        e->pri_head = (uint16_t)next;
    }

    e->lock_release_addr = 0x1ec03200u | lock_off;
    e->lock_release_val = owner;
    return result;
}

int32_t w34_hosted_secondary_pop(struct w34_hosted_env *e, uint32_t head)
{
    uint32_t next = (head + 1u) & 0xffffu;
    if (next == 0x4000u)
        next = 0u;

    if (e->sec_tail == next) {
        if (e->has_stats)
            e->sec_stats_empty += 1u;
        return -1;
    }
    e->sec_pop_total += 1u;
    if (e->has_stats)
        e->sec_stats_pop += 1u;
    int32_t result = (int32_t)e->sec_table[head];
    e->sec_head = (uint16_t)next;
    return result;
}
#else

static inline uint32_t rd32(uint32_t addr)
{
    return *(volatile uint32_t *)(uintptr_t)addr;
}

static inline uint16_t rd16u(uint32_t addr)
{
    return *(volatile uint16_t *)(uintptr_t)addr;
}

static inline int16_t rd16s(uint32_t addr)
{
    return *(volatile int16_t *)(uintptr_t)addr;
}

static inline void wr32(uint32_t addr, uint32_t val)
{
    *(volatile uint32_t *)(uintptr_t)addr = val;
}

static inline void wr16(uint32_t addr, uint16_t val)
{
    *(volatile uint16_t *)(uintptr_t)addr = val;
}

/* Source reconstruction of primary ordinary RX ID pop (0x84004c16, 182 bytes). */
int32_t w34_primary_pop_c(void)
{
    uint32_t gp;
    uint32_t hart;
    __asm__ volatile ("mv %0, gp" : "=r"(gp));
    __asm__ volatile ("csrr %0, mhartid" : "=r"(hart));

    uint32_t lock_off = (rd32(0x3e901bb8u) << 2) & 0x7cu;
    uint32_t owner = (hart << 8) & 0xffffu;
    wr32(0x1ec03180u | lock_off, owner | 0x40u);
    (void)rd32(0x1ec03000u | lock_off);

    uint32_t head = rd16u(0x3e901bb4u);
    uint32_t limit = rd32(gp - 0x7e8u);
    uint32_t next = (head + 1u) & 0xffffu;
    if (next == limit)
        next = 0u;

    uint32_t tail = rd16u(gp + 0x7ecu);
    uint32_t stats = rd32(0x3e901f08u);
    int32_t result;

    if (tail == next) {
        if (stats)
            wr32(stats + 0x54u, rd32(stats + 0x54u) + 1u);
        result = -1;
    } else {
        wr32(gp + 0x7f0u, rd32(gp + 0x7f0u) + 1u);
        if (stats)
            wr32(stats + 0x50u, rd32(stats + 0x50u) + 1u);
        uint32_t table = rd32(gp + 0x7dcu);
        result = (int32_t)rd16s(table + (head << 1));
        wr16(0x3e901bb4u, (uint16_t)next);
    }

    wr32(0x1ec03200u | lock_off, owner);
    return result;
}

/* Source reconstruction of secondary RX ID pop body (0x84004d9a..0x84004df5, preserving TX7 hooks). */
int32_t w34_secondary_pop_c(uint32_t head)
{
    uint32_t gp;
    __asm__ volatile ("mv %0, gp" : "=r"(gp));

    uint32_t next = (head + 1u) & 0xffffu;
    if (next == 0x4000u)
        next = 0u;

    uint32_t tail = rd16u(gp + 0x7d8u);
    uint32_t stats = rd32(0x3e901f08u);

    if (tail == next) {
        if (stats)
            wr32(stats + 0x20u, rd32(stats + 0x20u) + 1u);
        return -1;
    }

    wr32(gp + 0x7e8u, rd32(gp + 0x7e8u) + 1u);
    if (stats)
        wr32(stats + 0x1cu, rd32(stats + 0x1cu) + 1u);
    uint32_t table = rd32(gp + 0x7e0u);
    int32_t result = (int32_t)rd16s(table + (head << 1));
    wr16(0x3e901ba4u, (uint16_t)next);
    return result;
}
#endif
