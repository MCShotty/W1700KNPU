/* Reset-only, offline proposal. This is not the canonical W26 image. */
.option push
.option norvc
.option norelax

/* Link at 0x84004e42, replacing only the original 4-byte SH. */
.section .w26_reset_site,"ax",@progbits
.global w26_reset_hook
.type w26_reset_hook,@function
w26_reset_hook:
    jal zero, w26_reset_route
.size w26_reset_hook, .-w26_reset_hook

/* Link in an assigned slot of the W26 adapter window. Entry is a mid-body
 * continuation: preserve even caller-saved registers across the C call. */
.section .w26_reset_route,"ax",@progbits
.global w26_reset_route
.type w26_reset_route,@function
w26_reset_route:
    addi sp, sp, -64
    sw ra,  0(sp)
    sw t0,  4(sp)
    sw t1,  8(sp)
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

    mv a0, a4                     /* loaded secondary pointer */
    mv a1, a3                     /* native loop count 0x4000 */
    jal ra, w26_reset_index_fill
    sw a0, 48(sp)                 /* native a4 exit: one past table */
    lw t0, 44(sp)
    sw t0, 52(sp)                 /* native a5 exit: count */

    lw ra,  0(sp)
    lw t0,  4(sp)
    lw t1,  8(sp)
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
    jal zero, __w26_reset_rejoin  /* absolute linker symbol: 0x84004e4e */
.size w26_reset_route, .-w26_reset_route
.option pop
