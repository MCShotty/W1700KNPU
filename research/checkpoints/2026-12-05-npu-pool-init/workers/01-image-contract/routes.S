.option push
.option norvc
.option norelax
.macro hook section, symbol, target
    .section \section,"ax",@progbits
    .global \symbol
    .type \symbol,@function
\symbol:
    j \target
    .size \symbol, .-\symbol
.endm
hook .hook_reset, w26_reset_hook, w26_reset_route
hook .hook_small, w26_small_hook, w26_small_route
hook .hook_regular, w26_regular_hook, w26_regular_route
hook .hook_zero, w26_zero_hook, w26_zero_route

/* These are continuations inside existing functions, not new public call boundaries.
 * Retain their original live caller-saved registers, including ra from the real getter or acquire. */
.macro save
    addi sp, sp, -64
    sw ra, 0(sp)
    sw t0, 4(sp)
    sw t1, 8(sp)
    sw t2, 12(sp)
    sw t3, 16(sp)
    sw t4, 20(sp)
    sw t5, 24(sp)
    sw t6, 28(sp)
    sw a0, 32(sp)
    sw a1, 36(sp)
    sw a2, 40(sp)
    sw a3, 44(sp)
    sw a4, 48(sp)
    sw a5, 52(sp)
    sw a6, 56(sp)
    sw a7, 60(sp)
.endm
.macro restore
    lw ra, 0(sp)
    lw t0, 4(sp)
    lw t1, 8(sp)
    lw t2, 12(sp)
    lw t3, 16(sp)
    lw t4, 20(sp)
    lw t5, 24(sp)
    lw t6, 28(sp)
    lw a0, 32(sp)
    lw a1, 36(sp)
    lw a2, 40(sp)
    lw a3, 44(sp)
    lw a4, 48(sp)
    lw a5, 52(sp)
    lw a6, 56(sp)
    lw a7, 60(sp)
    addi sp, sp, 64
.endm
.section .pool_routes,"ax",@progbits
.macro boot_index name, join
    .global \name
    .type \name,@function
\name:
    save
    mv a1, a4
    jal ra, w26_index_fill
    sw a0, 32(sp)
    lw t0, 48(sp)
    sw t0, 52(sp)
    restore
    j \join
    .size \name, .-\name
.endm
boot_index w26_small_route, w26_small_done
boot_index w26_regular_route, w26_regular_done

.global w26_zero_route
.type w26_zero_route,@function
w26_zero_route:
    save
    mv a0, a5
    sub a1, a4, a5
    srli a1, a1, 1
    jal ra, w26_zero_fill
    sw a0, 52(sp)
    restore
    j w26_zero_done
.size w26_zero_route, .-w26_zero_route

.global w26_reset_route
.type w26_reset_route,@function
w26_reset_route:
    save
    mv a0, a4
    mv a1, a3
    jal ra, w26_index_fill
    sw a0, 48(sp)
    lw t0, 44(sp)
    sw t0, 52(sp)
    restore
    j w26_reset_done
.size w26_reset_route, .-w26_reset_route
.option pop
