/* Optional RV32 ILP32 offline proposal, s1:7, s2:81-125, s3:35-54.
 * No public entry, getter, wait, acquire, release or startup gate is replaced.
 * w26_adapters.ld places each single instruction at its cited original SH.
 */
    .option push
    .option norvc
    .option norelax

    .macro site section, symbol, adapter
    .pushsection \section,"ax",@progbits
    .globl \symbol
\symbol\():
    jal zero, \adapter
    .size \symbol, .-\symbol
    .popsection
    .endm

    site .w26.hook.reinit, w26_site_reinit, w26_adapt_reinit
    site .w26.hook.secondary, w26_site_secondary, w26_adapt_secondary
    site .w26.hook.regular, w26_site_regular, w26_adapt_regular
    site .w26.hook.scratch, w26_site_scratch, w26_adapt_scratch

    .pushsection .w26.adapters,"ax",@progbits
    .p2align 2

    /* Preserve the original RA and all integer caller-saved registers.
     * A conforming ILP32 callee preserves SP, GP, TP and s0-s11. */
    .macro save_callers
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

    .macro restore_callers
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

    .macro boot_index adapter, resume
    .type \adapter,@function
\adapter\():
    save_callers
    mv a1, a4             /* original bound; a0 is the published base */
    call w26_index16
    restore_callers
    slli a5, a4, 1
    add a0, a0, a5        /* original loop exit address */
    mv a5, a4             /* original index at exit */
    jal zero, \resume
    .size \adapter, .-\adapter
    .endm

    boot_index w26_adapt_secondary, w26_resume_secondary
    boot_index w26_adapt_regular, w26_resume_regular

    .type w26_adapt_scratch,@function
w26_adapt_scratch:
    save_callers
    mv a0, a5             /* original nonzero resident base */
    sub a1, a4, a5        /* a4 was already the exclusive end */
    srli a1, a1, 1
    call w26_clear16
    restore_callers
    mv a5, a4             /* only the scratch address advances */
    jal zero, w26_resume_scratch
    .size w26_adapt_scratch, .-w26_adapt_scratch

    .type w26_adapt_reinit,@function
w26_adapt_reinit:
    save_callers
    mv a0, a4             /* secondary base, loaded after both acquires */
    mv a1, a3             /* original 0x4000 bound */
    call w26_index16
    restore_callers
    slli a5, a3, 1
    add a4, a4, a5
    mv a5, a3
    jal zero, w26_resume_reinit
    .size w26_adapt_reinit, .-w26_adapt_reinit

    .popsection
    .option pop
