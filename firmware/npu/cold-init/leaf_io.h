#ifndef W1700K_COLD_LEAF_IO_H
#define W1700K_COLD_LEAF_IO_H
#include <stdint.h>
#ifdef W18_HOSTED
uint8_t w18_read8(uint32_t a);
uint32_t w18_read32(uint32_t a);
void w18_write8(uint32_t a, uint8_t v);
void w18_write16(uint32_t a, uint16_t v);
void w18_write32(uint32_t a, uint32_t v);
#else
static inline uint8_t w18_read8(uint32_t a) { return *(volatile uint8_t *)(uintptr_t)a; }
static inline uint32_t w18_read32(uint32_t a) { return *(volatile uint32_t *)(uintptr_t)a; }
static inline void w18_write8(uint32_t a, uint8_t v) { *(volatile uint8_t *)(uintptr_t)a = v; }
static inline void w18_write16(uint32_t a, uint16_t v) { *(volatile uint16_t *)(uintptr_t)a = v; }
static inline void w18_write32(uint32_t a, uint32_t v) { *(volatile uint32_t *)(uintptr_t)a = v; }
#endif
void w18_diag_l2(uint32_t fmt, uint32_t name);
uint32_t w18_clear(uint32_t dst, uint32_t value, uint32_t bytes);
void w18_table_pre(void);
void w18_table_mode(uint32_t mode);
void w18_table_post(void);
uint32_t w18_lookup_id(uint32_t selector);
void w18_register_irq(uint32_t irq, uint32_t handler, uint32_t mode);
uint32_t w18_l2_init(void);
uint32_t w18_tables_init(void);
uint32_t w18_aux_init(void);
#endif
