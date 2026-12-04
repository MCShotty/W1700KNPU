#ifndef W1700K_RX_STAGE_H
#define W1700K_RX_STAGE_H

#include <stdint.h>

enum {
    RXS_FIFO = 0x3e904594u,
    RXS_CURSOR = 0x3e902a7au,
    RXS_BUDGET = 0x3e9021f0u,
    RXS_POOL = 0x3e90396cu,
    RXS_STATS = 0x3e901f18u
};

struct rxs_batch {
    uint16_t head;
    uint16_t accepted;
    uint8_t valid;
    uint8_t commit;
};

static inline uint8_t rxs_u8(uint32_t a) { return *(volatile uint8_t *)(uintptr_t)a; }
static inline uint16_t rxs_u16(uint32_t a) { return *(volatile uint16_t *)(uintptr_t)a; }
static inline uint32_t rxs_u32(uint32_t a) { return *(volatile uint32_t *)(uintptr_t)a; }
static inline void rxs_w8(uint32_t a, uint8_t v) { *(volatile uint8_t *)(uintptr_t)a = v; }
static inline void rxs_w16(uint32_t a, uint16_t v) { *(volatile uint16_t *)(uintptr_t)a = v; }
static inline void rxs_w32(uint32_t a, uint32_t v) { *(volatile uint32_t *)(uintptr_t)a = v; }
static inline void rxs_bump(uint32_t a) { rxs_w32(a, rxs_u32(a) + 1u); }
static inline uint16_t rxs_next(uint16_t x) { ++x; return x == 128u ? 0u : x; }

void rxs_gather(struct rxs_batch *batch);
uint32_t rxs_attempt(uint32_t slot, uint32_t id);
void rxs_retire(const struct rxs_batch *batch);
void rxs_consume(void);
void rxs_delay(uint32_t iterations);
int32_t rxs_publish(uint32_t source, uint32_t total, uint32_t group, uint32_t flow,
                    uint32_t reason, uint32_t fragments, uint32_t segment,
                    uint32_t last, uint32_t metadata);
void rxs_free(uint32_t id);

#endif
