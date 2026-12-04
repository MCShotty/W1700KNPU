.section .text.rxr_discard,"ax",@progbits
.globl rxr_discard
.type rxr_discard,@function
rxr_discard:
    .word 0xfc250073 /* sf.cdiscard.d.l1 a0 */
    ret
.size rxr_discard, .-rxr_discard
