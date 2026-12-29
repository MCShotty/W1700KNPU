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

#if TX8_DL_SLOTS != 512 || TX8_DL_WAYS != 4 || TX8_DL_STRIDE != 8
#error "Review the folded bucket addressing before changing the table"
#endif

#if TX8_DL_CONTROL != 0x4780 || TX8_DL_SEQ != 0x4e00 || TX8_DL_BASE != 0x5000 || TX8_DL_COUNTS != 0x4800 || TX8_DL_ON != 2
#error "Review the local offsets and hart gate before changing the ABI"
#endif

/* A low-halfword match is provisional. Free and retired slots may still
 * have an old hash, including zero. Always continue to the next way.
 */
.macro try_slot offset
    lhu t2, (\offset + 4)(t1)
    bne t2, t0, .Lnext\@
    lw t2, (\offset)(t1)
    beqz t2, .Lnext\@
    .if \offset
    addi t1, t1, \offset
    .endif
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
    /* The only valid gate value is also the sole writer hart. */
    csrr t2, mhartid
    bne t1, t2, .Loff
    addi t1, t1, -2
    bnez t1, .Loff

    /* The Linux side checks the image capability before opening the
     * gate. Never interpret missing metadata as traffic for flow zero.
     */
    addi sp, sp, -48
    sw ra, 44(sp)
    lw a5, 4(a3)
    beqz a5, .Lmiss
    /* Fold the 15-bit FOE number into 128 four-way sets. The
     * low half of the key combines its quotient, validity and BSS.
     */
    slli t0, a5, 16
    srli t0, t0, 23
    xor t1, t0, a5
    andi t1, t1, 127
    slli t1, t1, 5
    li t2, 0x3e900000 + TX8_DL_BASE
    add t1, t1, t2
    lw a7, 8(a3)
    slli t3, a7, 1
    srli t3, t3, 16
    andi t3, t3, -512
    xori t0, t0, 256
    or t0, t0, t3
    try_slot 0
    try_slot 8
    try_slot 16
    try_slot 24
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
    sw t0, 8(sp)
    sw a1, 40(sp)
    sw a3, 36(sp)
    sw a4, 32(sp)
    sw t1, 28(sp)
    sw t2, 24(sp)
    lw a6, 0(a3)
    sw a5, 20(sp)
    sw a6, 16(sp)
    sw a7, 12(sp)
    jal ra, w1700k_native_band_forward
    bnez a0, .Lfailed
    /* A lease can change during the native call. Announce a writer
     * before checking the lease so Linux can safely reuse a slot.
     */
    lw a1, 28(sp)
    li t3, 0x3e900000 + TX8_DL_BASE
    sub t6, a1, t3
    srli t2, t6, 3
    andi t2, t2, -4
    add t2, t2, t3
    lw t4, -512(t2)
    addi t4, t4, 1
    sw t4, -512(t2)
    fence iorw, iorw

    lui t5, %hi(0x3e900000 + TX8_DL_CONTROL)
    lw t0, %lo(0x3e900000 + TX8_DL_CONTROL + 20)(t5)
    addi t0, t0, 1
    sw t0, %lo(0x3e900000 + TX8_DL_CONTROL + 20)(t5)
    lw t0, %lo(0x3e900000 + TX8_DL_GATE)(t5)
    li t1, TX8_DL_ON
    bne t0, t1, .Lchanged
    lw t0, 0(a1)
    lw t1, 24(sp)
    bne t0, t1, .Lchanged

    lw a3, 36(sp)
    lw a4, 32(sp)
    lw a5, 20(sp)
    lw a6, 16(sp)
    lw a7, 12(sp)
    lw t0, 4(a3)
    bne t0, a5, .Lchanged
    lw t0, 0(a3)
    bne t0, a6, .Lchanged
    lw t0, 8(a3)
    bne t0, a7, .Lchanged
    lbu t0, 0(a4)
    slli a6, a6, 6
    srli a6, a6, 20
    srli t1, a6, 11
    bne t0, t1, .Lchanged
    lw a2, 40(sp)
    sltiu t0, a2, 14
    bnez t0, .Linvalid
    srli t0, a2, 12
    bnez t0, .Linvalid

    /* Recheck all route bits, including the saved BSS/tag. */
    slli t0, a6, 16
    lw t1, 8(sp)
    or t0, t0, t1
    lw t1, 4(a1)
    bne t0, t1, .Linvalid

    /* Compute the address from the slot, never from shared input.
     * Low, middle and high segments skip boot records and scratch.
     */
    sltiu t0, t6, 768
    slli t6, t6, 1
    bnez t0, .Llow
    lui t0, 0x3e906
    add t6, t6, t0
    addi t6, t6, -256
    lui t0, 0x3e907
    bltu t6, t0, .Lcount
    addi t6, t6, 256
.Lcount:
    lw t0, 0(t6)
    lw t1, 8(t6)
    addi t0, t0, 1
    add t1, t1, a2
    sw t0, 0(t6)
    sw t1, 8(t6)
    bnez t0, 1f
    lw t0, 4(t6)
    addi t0, t0, 1
    sw t0, 4(t6)
1:
    bgeu t1, a2, .Ldone
    lw t0, 12(t6)
    addi t0, t0, 1
    sw t0, 12(t6)
.Ldone:
    fence iorw, iorw
    addi t4, t4, 1
    sw t4, -512(t2)
    lw ra, 44(sp)
    addi sp, sp, 48
    ret
.Llow:
    add t6, t6, t3
    addi t6, t6, -2048
    j .Lcount
.Linvalid:
    li a0, 1
.Lchanged:
    /* a0 is still zero on the changed-metadata path. */
    addi a1, t2, -512
    addi a2, t4, 1
    lw ra, 44(sp)
    addi sp, sp, 48
    jal zero, tx8_cdm4_rejected
.size w1700k_cdm4_forward, .-w1700k_cdm4_forward
