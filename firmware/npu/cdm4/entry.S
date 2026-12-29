/* SPDX-License-Identifier: GPL-2.0-only */
#include "airoha_tx8_cdm4.h"

/*
 * Private veneer at the ordinary hart-2 call site 0x84009eb6. s10 and
 * sp+43 are the descriptor and output group. s5, s8 and s9 are dead
 * across this call. The next loop or exit reloads them, including on
 * failure. s0 remains the original ID for the failure return path.
 * The builder pins the whole caller and the specialized submit ABI.
 */
.option norelax
.section .cdm4.entry,"ax",@progbits

#if TX8_DL_SLOTS != 512 || TX8_DL_WAYS != 4 || TX8_DL_STRIDE != 8
#error "Review the folded bucket addressing before changing the table"
#endif

#if TX8_DL_CONTROL != 0x4758 || TX8_DL_SEQ != 0x4e00 || TX8_DL_BASE != 0x5000 || TX8_DL_COUNTS != 0x4800 || TX8_DL_ON != 2
#error "Review the local offsets and hart gate before changing the ABI"
#endif

#if TX8_DL_ALIAS != 0x44110000 || TX8_DL_HASHES != 32768 || TX8_DL_HINT != 0x4780 || TX8_DL_VERSION != 4 || TX8_DL_SPILL != 15 || TX8_DL_SECONDARY != 11
#error "Review the spill directory and filters before changing the ABI"
#endif

#if TX8_DL_CACHE != 0x6480 || TX8_DL_CACHE_SIZE != 16 || TX8_DL_INDEX_FIRST != 258
#error "Review the spill cache addressing before changing the ABI"
#endif

/* A key match is provisional. Free and retired slots may still
 * have an old key. Always continue to the next way.
 */
.macro try_slot offset
    lw t2, (\offset + 4)(t1)
    bne t2, t0, .Lnext\@
    .if \offset
    addi t1, t1, \offset
    .endif
    lw s9, 0(t1)
    bnez s9, .Lmatch
    .if \offset
    addi t1, t1, -\offset
    .endif
.Lnext\@:
.endm

.macro make_key
    lw a7, 8(a3)
    lw a6, 0(a3)
    li t3, 0x7f000000
    and t3, t3, a7
    or t0, t0, t3
    srli t3, a6, 2
    li t4, 0xfff000
    and t3, t3, t4
    or t0, t0, t3
.endm

.macro try_set
    try_slot 0
    try_slot 8
    try_slot 16
    try_slot 24
.endm

.macro try_home
    srli t1, a5, 4
    xor t1, t1, a5
    xor t1, t1, t0
    andi t1, t1, 127
    slli t1, t1, 5
    /* The descriptor is still at s10. Reuse a3 for the slot base
     * and load each possible owner directly into s9. */
    li a3, 0x3e900000 + TX8_DL_BASE
    add t1, t1, a3
    try_set
.endm

.globl w1700k_cdm4_forward
.type w1700k_cdm4_forward,@function
w1700k_cdm4_forward:
    /* Retain the control page across submit for the miss counter.
     * A match repurposes s5 for its slot instead. */
    lui s5, %hi(0x3e900000 + TX8_DL_GATE)
    lw t1, %lo(0x3e900000 + TX8_DL_GATE)(s5)
    bnez t1, 1f
.Loff:
    jal zero, w1700k_cdm4_submit
1:
    /* Both lookup orders require hart 2. Keep the ordinary path short. */
    csrr t2, mhartid
    bne t1, t2, .Lcheck_first
    addi t1, t1, -2
    bnez t1, .Loff

    /* The Linux side checks the image capability before opening the
     * gate. Never interpret missing metadata as traffic for flow zero.
     */
    lw a5, 4(a3)
    beqz a5, .Lmiss
    /* MSG1[15] must be clear before using an FOE number. A full
     * local key includes WCID, group, BSS, quotient and placement.
     */
    slli t5, a5, 16
    bltz t5, .Lmiss
    srli t0, t5, 23
.Llocal:
    make_key
    try_home

    /* A hint byte per residue. Bits 0..3 and 6..7 independently
     * select up to two fallback sets. Bits 4 and 5 indicate possible
     * spills. The submitter writes its group directly at sp+43, so
     * a4 is available across the lookup.
     */
    andi s8, a5, 127
    add t3, s8, s5
    lbu t4, %lo(0x3e900000 + TX8_DL_HINT)(t3)
    beqz t4, .Lmiss
    srli a4, t4, 6
    andi t3, t4, 15
    sltiu t2, t3, TX8_DL_SECONDARY + 1
    beqz t2, .Lexclusive
    andi t6, t4, 48
    beqz t6, .Lalternate

    /* Check the small spill cache first on a possible directory
     * hit. A burst can skip the alternate sets and the external
     * reads. Only this hart writes the cache while the gate is open.
     */
.Lfilter:
    andi t2, t0, 1
    srl t6, t6, t2
    andi t6, t6, 16
    beqz t6, .Lalternate
.Lcache:
    xor t6, t0, a5
    andi t6, t6, 15
    slli t6, t6, 3
    lui t2, %hi(0x3e900000 + TX8_DL_CACHE)
    add t6, t6, t2
    li t2, 0x8000
    or t5, t5, t2
    lw t2, %lo(0x3e900000 + TX8_DL_CACHE)(t6)
    xor t2, t2, t5
    sltiu t4, t2, TX8_DL_SLOTS
    beqz t4, .Lalternate
    slli t2, t2, 3
    add t1, a3, t2
    lw t2, %lo(0x3e900000 + TX8_DL_CACHE + 4)(t6)
    lw s9, 0(t1)
    bne t2, s9, .Lalternate
    bnez s9, .Lspill_key
.Lalternate:
    beqz t3, .Lthird
    slli t2, t3, 8
    or t0, t0, t2
    /* The selector belongs to the residue, not a single physical
     * group. Use the high byte to distribute colliding members. */
    li t2, 13
    mul t2, t2, t3
    srli t4, a5, 8
    xor t1, s8, t4
    xor t1, t1, t2
    andi t1, t1, 127
    slli t1, t1, 5
    add t1, t1, a3
    try_set
.Lthird:
    beqz a4, .Lspill
    /* Replace the prior selector (possibly zero) in the key. For
     * each selector, the set and quotient recover the exact FOE ID.
     */
    addi t2, a4, TX8_DL_SECONDARY
    sub t2, t2, t3
    slli t2, t2, 8
    add t0, t0, t2
    slli t2, a4, 3
    add t2, t2, a4
    xor t1, s8, t2
    slli t1, t1, 5
    add t1, t1, a3
    try_set
.Lspill:
    beqz t6, .Lmiss
    /* The cache lookup left t6 pointing to the cache row and t5
     * holding the full expected tag. Only validated MSG1[14:0]
     * selects an external cell. The validity bit contributes +4
     * to address the owner word. Check all other bits before using
     * a nine-bit slot. A revoked cookie cannot hit a recycled slot.
     */
    srli t4, t5, 13
    li t3, TX8_DL_ALIAS
    add t4, t4, t3
    lw t2, 0(t4)
    beqz t2, .Lmiss
    fence iorw, iorw
    lw t4, -4(t4)
    xor t5, t4, t5
    sltiu t1, t5, TX8_DL_SLOTS
    beqz t1, .Lmiss
    slli t5, t5, 3
    add t1, a3, t5
    lw s9, 0(t1)
    bne s9, t2, .Lmiss
    sw t4, %lo(0x3e900000 + TX8_DL_CACHE)(t6)
    sw t2, %lo(0x3e900000 + TX8_DL_CACHE + 4)(t6)
.Lspill_key:
    li t3, 0xf00
    or t0, t0, t3
    lw t3, 4(t1)
    beq t3, t0, .Lmatch
.Lmiss:
    jal ra, w1700k_cdm4_submit
    bnez a0, .Lfailed
    lw a6, %lo(0x3e900000 + TX8_DL_CONTROL + 28)(s5)
    addi a6, a6, 1
    sw a6, %lo(0x3e900000 + TX8_DL_CONTROL + 28)(s5)
    jal zero, w1700k_cdm4_resume
.Lfailed:
    li a5, 0x3e900000 + TX8_DL_CONTROL
    lw a6, 36(a5)
    addi a6, a6, 1
    sw a6, 36(a5)
    jal zero, w1700k_cdm4_resume

.Lmatch:
    /* submit preserves the key in t0 and the original words in a5..a7. */
    mv s5, t1
    jal ra, w1700k_cdm4_submit
    bnez a0, .Lfailed
    /* A lease can change during the native call. Announce a writer
     * before checking the lease so Linux can safely reuse a slot.
     */
    li t3, 0x3e900000 + TX8_DL_BASE
    sub t6, s5, t3
    srli t2, t6, 3
    andi t2, t2, -4
    add t2, t2, t3
    lw t4, -512(t2)
    addi t4, t4, 1
    sw t4, -512(t2)
    fence iorw, iorw

    lui t5, %hi(0x3e900000 + TX8_DL_CONTROL)
    lw a1, %lo(0x3e900000 + TX8_DL_CONTROL + 20)(t5)
    addi a1, a1, 1
    sw a1, %lo(0x3e900000 + TX8_DL_CONTROL + 20)(t5)
    lw a1, %lo(0x3e900000 + TX8_DL_GATE)(t5)
    li t1, TX8_DL_ON
    bne a1, t1, .Lcheck_order
.Lvalidate:
    lw a1, 0(s5)
    bne a1, s9, .Lchanged

    lw a1, 20(s10)
    bne a1, a5, .Lchanged
    lw a1, 16(s10)
    bne a1, a6, .Lchanged
    lw a1, 24(s10)
    bne a1, a7, .Lchanged
    lbu a1, 43(sp)
    srli t1, a6, 25
    andi t1, t1, 1
    bne a1, t1, .Lchanged
    sltiu a1, s8, 14
    bnez a1, .Linvalid
    srli a1, s8, 12
    bnez a1, .Linvalid

    /* Recheck the complete key used before the native call. */
    lw t1, 4(s5)
    bne t0, t1, .Linvalid

    /* Compute the address from the slot, never from shared input.
     * Low, middle and high segments skip boot records and scratch.
     */
    addi t0, t6, -768
    slli t6, t6, 1
    bltz t0, .Llow
    lui t1, 0x3e906
    add t6, t6, t1
    sltiu t0, t0, 1408
    beqz t0, .Lcount
    addi t6, t6, -256
.Lcount:
    lw t0, 0(t6)
    lw t1, 8(t6)
    addi t0, t0, 1
    add t1, t1, s8
    sw t0, 0(t6)
    sw t1, 8(t6)
    bnez t0, 1f
    lw t0, 4(t6)
    addi t0, t0, 1
    sw t0, 4(t6)
1:
    bgeu t1, s8, .Ldone
    lw t0, 12(t6)
    addi t0, t0, 1
    sw t0, 12(t6)
.Ldone:
    fence iorw, iorw
    addi t4, t4, 1
    sw t4, -512(t2)
    jal zero, w1700k_cdm4_resume
.Llow:
    add t6, t6, t3
    addi t6, t6, -2048
    j .Lcount
    /* At high turnover Linux may know that an entire residue has
     * only indexed leases. Selector 15 then skips all local sets.
     * Never turn a possible spill into a DRAM read on a local hit.
     */
.Lcheck_first:
    addi t1, t1, -TX8_DL_INDEX_FIRST
    bnez t1, .Loff
    addi t2, t2, -2
    bnez t2, .Loff
    lw a5, 4(a3)
    beqz a5, .Lmiss
    slli t5, a5, 16
    bltz t5, .Lmiss
    srli t0, t5, 23
    andi t1, a5, 127
    add t1, t1, s5
    lbu t4, %lo(0x3e900000 + TX8_DL_HINT)(t1)
    andi t3, t4, 15
    li t2, 15
    bne t3, t2, .Llocal
    andi t3, t0, 1
    srl t6, t4, t3
    andi t6, t6, 16
    beqz t6, .Lmiss
    make_key
    li a3, 0x3e900000 + TX8_DL_BASE
    li a4, 0
    li t3, 0
    j .Lcache
.Lexclusive:
    /* A malformed secondary must never be used as a third-set key. */
    li t2, 15
    bne t3, t2, .Lmiss
    bnez a4, .Lmiss
    li t3, 0
    andi t6, t4, 48
    j .Lfilter
.Lcheck_order:
    /* An order change never revokes a lease. Closing the gate does. */
    addi a1, a1, -TX8_DL_INDEX_FIRST
    beqz a1, .Lvalidate
    j .Lchanged
.Linvalid:
    li a0, 1
.Lchanged:
    /* a0 is still zero on the changed-metadata path. */
    addi a1, t2, -512
    addi a2, t4, 1
    lui ra, %hi(w1700k_cdm4_resume)
    addi ra, ra, %lo(w1700k_cdm4_resume)
    jal zero, tx8_cdm4_rejected
.size w1700k_cdm4_forward, .-w1700k_cdm4_forward

/* A zero-initialized section in the existing 2 MiB checked load window.
 * Keep its entire extent visible to the linker, image verifier and loader.
 */
.section .cdm4.index,"aw",@nobits
.balign 8
.globl w1700k_cdm4_index
.type w1700k_cdm4_index,@object
w1700k_cdm4_index:
    .zero TX8_DL_BYTES
.size w1700k_cdm4_index, .-w1700k_cdm4_index
