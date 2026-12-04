#include "prefix.h"

#ifndef W17_HOSTED
#if !defined(__riscv) || __riscv_xlen != 32 || !defined(W17_FIXED_S0)
#error "Build prefix.c for RV32 with -ffixed-x8 -fomit-frame-pointer -DW17_FIXED_S0"
#endif
#endif

#define TX0_DESC_WORD 0x3e9021ecu
#define TX1_DESC_WORD 0x3e90459cu
#define TX0_DIAG_FMT  0x8401cd1cu
#define TX1_DIAG_FMT  0x8401cd4cu
#define DIAG_FUNCTION 0x8401c370u

#ifndef W17_HOSTED
__attribute__((section(".cold_prefix.text")))
#endif
uint32_t w17_setup_prefix(void)
{
    uint32_t desc, last;
#ifndef W17_HOSTED
    uint32_t saved_s0;

    /* x8 is reserved for this entire TU. Keep our own C return ABI. */
    __asm__ volatile ("mv %0, s0" : "=r"(saved_s0) :: "memory");
#endif
    (void)w17_first();
#ifndef W17_HOSTED
    /* Native e33a/e33e: only after first returns, before second enters. */
    __asm__ volatile ("li s0, %0" :: "i"(W17_RING_PTR_WORD) : "memory");
#endif
    (void)w17_second();

    desc = w17_lookup(w17_read32(W17_RING_PTR_WORD), 1u, 3u);
    w17_write32(TX0_DESC_WORD, desc);
    if (desc == 0)
        w17_diag(TX0_DIAG_FMT, DIAG_FUNCTION, 0);

    /* Both native paths load the pointer again, after any ring0 diagnostic. */
    desc = w17_lookup(w17_read32(W17_RING_PTR_WORD), 1u, 4u);
    w17_write32(TX1_DESC_WORD, desc);
    if (desc == 0)
        w17_diag(TX1_DIAG_FMT, DIAG_FUNCTION, 0);

    (void)w17_primary_init();
    (void)w17_aux_init();
    last = w17_rx_init();
#ifndef W17_HOSTED
    /* w17_enter reinstates the native live value before rejoin. */
    __asm__ volatile ("mv s0, %0" :: "r"(saved_s0) : "memory");
#endif
    return last;
}
