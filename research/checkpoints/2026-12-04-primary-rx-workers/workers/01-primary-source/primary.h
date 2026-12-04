#ifndef RXP_PRIMARY_H
#define RXP_PRIMARY_H

#include <stdint.h>

void rxp_consume(uint32_t lane);

/* Bound by the firmware link, not implemented by the consumer. */
uint32_t rxp_publish(uint32_t payload, uint32_t length, uint32_t lane,
                     uint32_t field4, uint32_t field11, uint32_t flags_hi,
                     uint32_t field8, uint32_t flag1, uint32_t metadata);
void rxp_free(uint32_t id);

/* Control-only return through the selected firmware tail in production. */
#if defined(RXP_TEST) && !defined(RXP_TEST_DEFER)
static inline void rxp_selected_defer0(void) {}
#else
void rxp_selected_defer0(void);
#endif

#ifdef RXP_TEST
extern uint8_t rxp_u8(uint32_t addr);
extern uint16_t rxp_u16(uint32_t addr);
extern uint32_t rxp_u32(uint32_t addr);
extern void rxp_w8(uint32_t addr, uint8_t value);
extern void rxp_w16(uint32_t addr, uint16_t value);
extern void rxp_w32(uint32_t addr, uint32_t value);
#else
static inline uint8_t rxp_u8(uint32_t addr)
{
    return *(const volatile uint8_t *)(uintptr_t)addr;
}

static inline uint16_t rxp_u16(uint32_t addr)
{
    return *(const volatile uint16_t *)(uintptr_t)addr;
}

static inline uint32_t rxp_u32(uint32_t addr)
{
    return *(const volatile uint32_t *)(uintptr_t)addr;
}

static inline void rxp_w8(uint32_t addr, uint8_t value)
{
    *(volatile uint8_t *)(uintptr_t)addr = value;
}

static inline void rxp_w16(uint32_t addr, uint16_t value)
{
    *(volatile uint16_t *)(uintptr_t)addr = value;
}

static inline void rxp_w32(uint32_t addr, uint32_t value)
{
    *(volatile uint32_t *)(uintptr_t)addr = value;
}
#endif

#endif
