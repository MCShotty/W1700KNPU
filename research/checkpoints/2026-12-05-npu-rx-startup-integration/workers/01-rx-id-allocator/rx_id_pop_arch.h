#ifndef W1700K_W19_RX_ID_POP_ARCH_H
#define W1700K_W19_RX_ID_POP_ARCH_H

#include <stdint.h>

/* Local to this helper: no arbitrary CSR access or IRQ-state operations. */
#ifdef W19_HOSTED
uint32_t w19_rx_idpop_mhartid(void);
uint32_t w19_rx_idpop_gp(void);
#else
#if !defined(__riscv) || !defined(__riscv_xlen) || (__riscv_xlen != 32)
#error "RX ID-pop requires RV32 or W19_HOSTED"
#endif

static inline uint32_t w19_rx_idpop_mhartid(void)
{
    uint32_t id;
    /* s2:41. Compiler ordering against the subsequent MMIO/SRAM accesses;
       the clobber does not emit a hardware fence. */
    __asm__ volatile ("csrr %0, 0xf14" : "=r" (id) : : "memory");
    return id;
}

static inline uint32_t w19_rx_idpop_gp(void)
{
    uint32_t value;
    __asm__ volatile ("mv %0, gp" : "=r" (value));
    return value;
}
#endif

#endif
