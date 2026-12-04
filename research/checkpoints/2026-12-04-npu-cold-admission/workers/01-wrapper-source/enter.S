#include "prefix.h"

    .section .cold_prefix.entry,"ax",@progbits
    .option push
    .option norelax
    .option norvc
    .p2align 2
    .globl w17_enter
    .type w17_enter,@function
w17_enter:
    /* Native prologue already saved s0/ra at 8(sp)/12(sp). No bridge frame. */
    jal     ra, w17_setup_prefix
    /* C has unwound; preserve its a0 and leave the saved words for stock. */
    li      s0, W17_RING_PTR_WORD
    jal     zero, w17_rejoin      /* Execute the existing selected JAL at e37a. */
    .size w17_enter, .-w17_enter
    .option pop
