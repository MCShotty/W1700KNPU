/* RV32 host RX ring selection. The descriptor writer owns the copy and publication fences. */
#include <stdint.h>

#define WORD(addr) (*(volatile uint32_t *)(uintptr_t)(addr))
#define BYTE(addr) (*(volatile uint8_t *)(uintptr_t)(addr))
#define RX_BASE0 0x1ec0d180u
#define RX_BASE1 0x1ec0d190u
#define CACHE0 0x3e904710u
#define CACHE1 0x3e90470cu
#define REFRESH 0x3e9046e1u
#define STATS0 0x3e901f04u
#define STATS1 0x3e901f18u
#define STATS_OTHER 0x3e901f08u
#define RING_SIZE 512u
#define SLOT_BYTES 24u

extern void w1700k_rx_write_slot(uint32_t slot, uint32_t source, uint32_t length,
                                 uint32_t flow, uint32_t reason, uint32_t fragments,
                                 uint32_t segment_length, uint32_t last, uint32_t metadata);
extern void w1700k_rx_diagnostic(const char *format, ...);
extern const char w1700k_rx_invalid_group[];

static inline uint32_t ring_alias(uint32_t dma)
{
    return (dma & 0x3fffffffu) | 0x40000000u;
}

static inline void count(uint32_t pointer_cell, uint32_t offset)
{
    uint32_t stats = WORD(pointer_cell);
    WORD(stats + offset)++;
}

__attribute__((section(".rx_ring")))
int w1700k_rx_ring_publish(uint32_t source, uint32_t length, uint32_t group,
                           uint32_t flow, uint32_t reason, uint32_t fragments,
                           uint32_t segment_length, uint32_t last, uint32_t metadata)
{
    uint32_t stats, producer, head, look, base;

    if (BYTE(REFRESH)) {
        uint32_t a = WORD(RX_BASE0);
        uint32_t b = WORD(RX_BASE1);
        WORD(CACHE0) = ring_alias(a);
        BYTE(REFRESH) = 0;
        WORD(CACHE1) = ring_alias(b);
    }
    if (group > 1) {
        count(STATS_OTHER, 0x8c);
        w1700k_rx_diagnostic(w1700k_rx_invalid_group);
        return -1;
    }
    stats = group ? STATS1 : STATS0;
    count(stats, 0x8c);
    producer = RX_BASE0 + 8 + 16 * group;
    head = WORD(producer);
    look = head + 2;
    if (look >= RING_SIZE)
        look -= RING_SIZE;
    base = WORD(group ? CACHE1 : CACHE0);
    if (BYTE(base + SLOT_BYTES * look) & 1) {
        count(stats, 0xec);
        /* Both stores are observable, even though the final cursor is unchanged. */
        WORD(producer) = head ? head - 1 : RING_SIZE - 1;
        WORD(producer) = head;
        return -1;
    }
    w1700k_rx_write_slot(base + SLOT_BYTES * head, source, length, flow, reason,
                         fragments, segment_length, last, metadata);
    head++;
    WORD(producer) = head < RING_SIZE ? head : 0;
    return 0;
}
