#ifndef W1700K_W19_H
#define W1700K_W19_H
#include <stdint.h>
#ifdef W19_HOSTED
uint32_t w19_read(uint32_t address, unsigned width);
void w19_write(uint32_t address, unsigned width, uint32_t value);
uint32_t w19_call(uint32_t address, unsigned argc, uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3);
void w19_fence(void);
#else
static inline uint32_t w19_read(uint32_t a, unsigned n) {
    if (n == 1) return *(volatile uint8_t *)(uintptr_t)a;
    if (n == 2) return *(volatile uint16_t *)(uintptr_t)a;
    return *(volatile uint32_t *)(uintptr_t)a;
}
static inline void w19_write(uint32_t a, unsigned n, uint32_t v) {
    if (n == 1) *(volatile uint8_t *)(uintptr_t)a = (uint8_t)v;
    else if (n == 2) *(volatile uint16_t *)(uintptr_t)a = (uint16_t)v;
    else *(volatile uint32_t *)(uintptr_t)a = v;
}
static inline uint32_t w19_call(uint32_t a, unsigned n, uint32_t x, uint32_t y, uint32_t z, uint32_t t) {
    (void)n;
    return ((uint32_t (*)(uint32_t,uint32_t,uint32_t,uint32_t))(uintptr_t)a)(x,y,z,t);
}
static inline void w19_fence(void) { __asm__ volatile ("fence iorw, iorw" ::: "memory"); }
#endif
#endif
