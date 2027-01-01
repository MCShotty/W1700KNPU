/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Ordinary CDM4 publication, specialized from the W23 forward contract.
 * Private ABI at the one pinned RX call site. The ready path never
 * spills. s10 points to the source descriptor, sp+43 receives the group.
 * Preserve t0, a5..a7 (observer snapshots), s5/s9 (lease) and s0 (the
 * original packet ID for the caller's failure path). s8 is dead after
 * the call and carries the full, unmasked length back to the observer.
 */
.option norelax
.section .cdm4.submit,"ax",@progbits
.balign 4

/* Read each pointer afresh. The current and lookahead reads can see
 * different DMA bases. Neither the wait flag nor a timeout is a grant.
 */
.macro load_pointer reg, addr
    lui \reg, %hi(\addr)
    lw \reg, %lo(\addr)(\reg)
.endm

.macro delay reg
    addi sp, sp, -16
    li \reg, 10000
.Ldelay\@:
    addi \reg, \reg, -1
    sw \reg, 0(sp)
    bnez \reg, .Ldelay\@
    addi sp, sp, 16
.endm

.macro stat offset
    lui a3, 0x3e902
    bnez t3, .Lupper\@
    lw a3, -252(a3)
    j .Lstat\@
.Lupper\@:
    lw a3, -232(a3)
.Lstat\@:
    lw a4, \offset(a3)
    addi a4, a4, 1
    sw a4, \offset(a3)
.endm

.macro publish
    sw a0, 0(t4)
    sw zero, 8(t4)
    li a4, 0x40800000
    sw a4, 4(t4)
    lw a3, 4(t4)
.endm


/* The ring depth and DMA pointer are constant for each half. Keep
 * the lookahead offset in a1 across waits, but reload the DMA base
 * on every poll. Do not mask a fresh cursor on the success path.
 */
.macro select_ring id, mask, ptr
    lhu a3, 0(t6)
    slli a4, a3, 4
    add t4, t4, a4
    sb t3, 43(sp)
    slli a4, a3, 7
    add t5, t5, a4
    lw a4, 4(t4)
    bgez a4, .Lcurrent_busy
.Lnext\id:
    addi a3, a3, 1
    andi a1, a3, \mask
    slli a1, a1, 4
.Lpoll\id:
    load_pointer a3, \ptr
    add a3, a3, a1
    lw a4, 4(a3)
    bgez a4, .Lnext_busy
.endm

.globl w1700k_cdm4_submit
.type w1700k_cdm4_submit,@function
w1700k_cdm4_submit:
    mv s8, a1
    li a1, 1000
.Lselect:
    lw t1, 16(s10)
    srli t3, t1, 25
    andi t3, t3, 1
    lw t2, 24(s10)
    bnez t3, .Lupper
    lui t6, 0x3e902
    lw t4, 492(t6)
    lw t5, -200(t6)
    li t6, 0x3e903978
    select_ring 0, 511, 0x3e9021ec
    j .Lformat
.Lupper:
    load_pointer t4, 0x3e90459c
    load_pointer t5, 0x3e902abc
    li t6, 0x3e9021f4
    select_ring 1, 1023, 0x3e90459c

    /* Preserve the five native TXP stores, in order, including the
     * broadcast WCID translation and the raw high bit of MSG2.
     */
.Lformat:
    srli a3, t1, 26
    andi a3, a3, 15
    slli a3, a3, 8
    srli a4, t2, 24
    andi a4, a4, 127
    or a3, a3, a4
    li a4, 0x210000
    or a3, a3, a4
    sw a3, 36(t5)
    srli t2, t2, 31
    slli t2, t2, 2
    slli a2, a2, 16
    or a2, a2, t2
    ori a2, a2, 384
    sw a2, 32(t5)
    srli t1, t1, 14
    andi t1, t1, 2047
    li a3, 2047
    beq t1, a3, .Lbroadcast
    slli t1, t1, 16
    ori t1, t1, 8
.Lwcid:
    sw t1, 40(t5)
    sw a0, 48(t5)
    slli a4, s8, 20
    srli a4, a4, 20
    sw a4, 52(t5)
    slli a0, t5, 3
    srli a0, a0, 3
    publish
    bltz a3, .Lretry

    /* The live cursor can have changed since selection. An increment
     * beyond the ring, including 16-bit overflow, writes zero.
     */
.Ladvance:
    lhu a4, 0(t6)
    addi a4, a4, 1
    /* Valid cursors satisfy (next / 512) <= group. */
    srli a3, a4, 9
    bltu t3, a3, .Lwrap

    sh a4, 0(t6)
    li a0, 0
    ret
.Lwrap:
    sh zero, 0(t6)
    li a0, 0
    ret
.Lbroadcast:
    li t1, 0x0fff0008
    j .Lwcid

.Lretry:
    li t1, 5
.Lrewrite:
    delay a3
    stat 384
    publish
    addi t1, t1, -1
    /* The fifth rewrite fails even if the final readback clears. */
    beqz t1, .Lfailed
    bltz a3, .Lrewrite
    j .Ladvance
.Lfailed:
    li a0, -1
    ret

.Lnext_busy:
    lui a3, 0x3e904
    lbu a4, 0x6f5(a3)
    bnez a4, .Lformat
    stat 392
    delay a3
    beqz t3, .Lpoll0
    j .Lpoll1

.Lnext:
    beqz t3, .Lnext0
    j .Lnext1
.Lcurrent_busy:
    beqz a1, .Lnext
    lui a4, 0x3e904
    lbu a4, 0x6f5(a4)
    bnez a4, .Lnext
    li a4, 1000
    beq a1, a4, .Llog
    li a4, 1
    beq a1, a4, .Llog
.Lspin:
    stat 344
    delay a3
    addi a1, a1, -1
    j .Lselect

    /* Only the first and last delayed current-slot polls log.
     * Keep all live caller-saved registers across the vendor diagnostic.
     */
.Llog:
    addi sp, sp, -48
    sw t3, 32(sp)
    sw ra, 28(sp)
    sw t0, 24(sp)
    sw a0, 20(sp)
    sw a1, 16(sp)
    sw a2, 12(sp)
    sw a5, 8(sp)
    sw a6, 4(sp)
    sw a7, 0(sp)
    lui a4, 0x3e904
    bnez t3, .Llog_upper
    lw a2, 0x700(a4)
    li a0, 0x8401ce74
    j .Llog_call
.Llog_upper:
    lw a2, 0x6fc(a4)
    li a0, 0x8401ce98
.Llog_call:
    mv a1, a3
    lw a2, 12(a2)
    jal ra, w1700k_cdm4_log
    lw a7, 0(sp)
    lw a6, 4(sp)
    lw a5, 8(sp)
    lw a2, 12(sp)
    lw a1, 16(sp)
    lw a0, 20(sp)
    lw t0, 24(sp)
    lw ra, 28(sp)
    lw t3, 32(sp)
    addi sp, sp, 48
    j .Lspin
.size w1700k_cdm4_submit, .-w1700k_cdm4_submit
