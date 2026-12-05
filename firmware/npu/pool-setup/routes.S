.option push
.option norvc
.option norelax
.section .setup_routes,"ax",@progbits

/* Continuations are not normal ABI boundaries; C must not alter any original live temporary. */
.macro regs op
    \op ra, 0(sp)
    \op t0, 4(sp)
    \op t1, 8(sp)
    \op t2, 12(sp)
    \op t3, 16(sp)
    \op t4, 20(sp)
    \op t5, 24(sp)
    \op t6, 28(sp)
    \op a0, 32(sp)
    \op a1, 36(sp)
    \op a2, 40(sp)
    \op a3, 44(sp)
    \op a4, 48(sp)
    \op a5, 52(sp)
    \op a6, 56(sp)
    \op a7, 60(sp)
.endm
.macro save
    addi sp, sp, -64
    regs sw
.endm
.macro restore
    regs lw
    addi sp, sp, 64
.endm
.macro begin name
    .globl \name
    .type \name,@function
\name:
.endm
.macro finish name, target
    j \target
    .size \name, .-\name
.endm

begin w28_stand_route
    save
    jal ra, w28_descriptors
    restore
    li a1, 28
    li a2, 29
    li a3, 19
    li a4, 20
    li a5, 0x3e901bc4
    finish w28_stand_route, w28_stand_join

begin w28_boot_route
    addi sp, sp, -16
    sw ra, 12(sp)
    save
    jal ra, w28_descriptors
    restore
    li a0, 0x8a
    li a4, 0x3e901eb4
    li a5, 0x3e901ebe
    finish w28_boot_route, w28_boot_join

.macro pointer name, offset, join
    begin \name
    save
    mv a1, a0
    addi a0, gp, \offset
    jal ra, w28_pointer
    restore
    finish \name, \join
.endm
pointer w28_small_ptr_route, 0x7e0, w28_small_ptr_join
begin w28_small_clear_route
    save
    mv a0, gp
    jal ra, w28_clear_small
    restore
    finish w28_small_clear_route, w28_small_clear_join
pointer w28_regular_ptr_route, 0x7dc, w28_regular_ptr_join

begin w28_finish_route
    save
    mv a1, a0
    mv a0, gp
    jal ra, w28_finish
    restore
    li a5, 0x3e901f38
    finish w28_finish_route, w28_finish_join
.option pop
