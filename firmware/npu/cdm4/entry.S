/* SPDX-License-Identifier: GPL-2.0-only */
#include "airoha_tx8_cdm4.h"

/*
 * This symbol is reached only from the ordinary hart-2 service at
 * 0x84009eb6. It replaces one jal. Preserve the five native arguments
 * a0..a4 and the native result, including the failed-publication path.
 * Run no code on the reset/recovery walk or the host injection path.
 */
.option norelax
.section .cdm4.entry,"ax",@progbits

#if TX8_DL_SLOTS != 128 || TX8_DL_WAYS != 4 || TX8_DL_STRIDE != 40
#error "Review the folded bucket addressing before changing the table"
#endif

/* Read owner before trusting the key. Free and retired slots may still
 * have an old hash, including zero. Always continue to the next way.
 */
.macro try_slot offset
    lw t2, (\offset + 4)(t1)
    bne t2, t0, .Lnext\@
    lw t2, (\offset)(t1)
    beqz t2, .Lnext\@
    addi t1, t1, \offset
    j .Lmatch
.Lnext\@:
.endm

.globl w1700k_cdm4_forward
.type w1700k_cdm4_forward,@function
w1700k_cdm4_forward:
    lui t0, %hi(0x3e900000 + TX8_DL_GATE)
    lw t1, %lo(0x3e900000 + TX8_DL_GATE)(t0)
    bnez t1, 1f
.Loff:
    jal zero, w1700k_native_band_forward
1:
    li t2, TX8_DL_ON
    bne t1, t2, .Loff
    csrr t1, mhartid
    addi t1, t1, -2
    bnez t1, .Loff

    /* The Linux side checks the image capability before opening the
     * gate. Never interpret missing metadata as traffic for flow zero.
     */
    addi sp, sp, -48
    sw ra, 44(sp)
    lw a5, 4(a3)
    beqz a5, .Lmiss
    /* MSG1[15:0] is the FOE candidate. Fold bits 0..14 in groups
     * of five, as in tx8_dl_bucket(), and multiply by 4 * 40 bytes.
     */
    slli t0, a5, 16
    srli t0, t0, 16
    srli t1, a5, 5
    srli t2, a5, 10
    xor t1, t1, t2
    xor t1, t1, t0
    andi t1, t1, 31
    slli t2, t1, 2
    add t1, t1, t2
    slli t1, t1, 5
    li t2, 0x3e900000 + TX8_DL_BASE
    add t1, t1, t2
    try_slot 0
    try_slot 40
    try_slot 80
    try_slot 120
.Lmiss:
    jal ra, w1700k_native_band_forward
    bnez a0, .Lfailed
    li a5, 0x3e900000 + TX8_DL_CONTROL
    lw a6, 28(a5)
    lw a7, 20(a5)
    addi a6, a6, 1
    addi a7, a7, 1
    sw a6, 28(a5)
    sw a7, 20(a5)
    j .Lret
.Lfailed:
    li a5, 0x3e900000 + TX8_DL_CONTROL
    lw a6, 36(a5)
    addi a6, a6, 1
    sw a6, 36(a5)
.Lret:
    lw ra, 44(sp)
    addi sp, sp, 48
    ret

.Lmatch:
    fence iorw, iorw
    lw t3, 4(t1)
    bne t3, t0, .Lmiss
    sw a1, 40(sp)
    sw a3, 36(sp)
    sw a4, 32(sp)
    sw t1, 28(sp)
    sw t2, 24(sp)
    lw a6, 0(a3)
    lw a7, 8(a3)
    sw a5, 20(sp)
    sw a6, 16(sp)
    sw a7, 12(sp)
    jal ra, w1700k_native_band_forward
    bnez a0, .Lfailed
    /* The leaf accounts a successful handoff only if the ownership
     * token, full metadata and output group still match the input.
     */
    lw a0, 28(sp)
    lw a1, 24(sp)
    lw a2, 40(sp)
    lw a3, 36(sp)
    lw a4, 32(sp)
    lw a5, 20(sp)
    lw a6, 16(sp)
    lw a7, 12(sp)
    lw ra, 44(sp)
    addi sp, sp, 48
    jal zero, tx8_cdm4_handoff
.size w1700k_cdm4_forward, .-w1700k_cdm4_forward
