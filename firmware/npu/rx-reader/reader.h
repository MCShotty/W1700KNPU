#ifndef W1700K_RX_READER_H
#define W1700K_RX_READER_H

#include <stdint.h>

struct rxr_packet {
    uint32_t total;
    uint16_t id[7], length[7];
    uint8_t count, discarding;
};

static inline uint8_t rxr_u8(uint32_t a) { return *(volatile uint8_t *)(uintptr_t)a; }
static inline uint16_t rxr_u16(uint32_t a) { return *(volatile uint16_t *)(uintptr_t)a; }
static inline uint32_t rxr_u32(uint32_t a) { return *(volatile uint32_t *)(uintptr_t)a; }
static inline void rxr_s8(uint32_t a, uint8_t x) { *(volatile uint8_t *)(uintptr_t)a = x; }
static inline void rxr_s16(uint32_t a, uint16_t x) { *(volatile uint16_t *)(uintptr_t)a = x; }
static inline void rxr_s32(uint32_t a, uint32_t x) { *(volatile uint32_t *)(uintptr_t)a = x; }
static inline void rxr_inc(uint32_t a) { rxr_s32(a, rxr_u32(a) + 1u); }
static inline uint32_t rxr_cached(uint32_t a) { return (a & 0x3fffffffu) | 0x40000000u; }

uint32_t w1700k_rx_read(void);
unsigned rxr_span(struct rxr_packet *, uint32_t indication, uint32_t raw, uint32_t count, uint32_t *tail);
void rxr_return_block(uint32_t raw);
void rxr_record(struct rxr_packet *, uint32_t indication, uint32_t word4, uint32_t word_c, uint16_t id);
void rxr_singleton(uint32_t indication, uint16_t id, uint32_t metadata, uint32_t source_header);

void rxr_discard(uint32_t address);
uint32_t rxr_enqueue(uint32_t id, uint32_t total, uint32_t flow, uint32_t reason,
                     uint32_t group, uint32_t flags, uint32_t length);
void rxr_release(uint32_t id);
void rxr_diagnostic(const char *message);

#endif
