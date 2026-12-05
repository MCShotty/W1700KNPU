/* Original public wrappers only. Assemble as RV32IMAC / ILP32.
 * All direct-call and PC-relative data targets are supplied by reference.ld.
 */
    .option push
    .option rvc
    .option norelax

    .macro wrapper_begin name, kind
    .section .ref.\kind,"ax",@progbits
    .p2align 1
    .globl \name
    .type \name, @function
\name:
    .endm

    .macro wrapper_end name
    .size \name, .-\name
    .endm

    /* JAL ra, target, forced to the 32-bit J format with R_RISCV_JAL.
     * Keep RVC enabled: some 32-bit instructions start at PC == 2 mod 4.
     */
    .macro native_call target
    .insn j 0x6f, ra, \target
    .endm

    .macro plain_body target
    c.addi sp, -16
    c.swsp ra, 12(sp)
    native_call \target
    c.lwsp ra, 12(sp)
    c.li a0, 1
    c.addi sp, 16
    c.jr ra
    .endm

    wrapper_begin npu_table_1c0, band0
    lbu a0, 8(a0)
    plain_body __native_band0
    wrapper_end npu_table_1c0

    wrapper_begin npu_table_1f8, txcheck
    c.addi sp, -16
    c.swsp s0, 8(sp)
    addi a2, zero, 0xbe
    c.mv s0, a0
.Ltx_name_hi:
    auipc a1, %pcrel_hi(__txcheck_name)
    addi a1, a1, %pcrel_lo(.Ltx_name_hi)
.Ltx_format_hi:
    auipc a0, %pcrel_hi(__txcheck_format)
    addi a0, a0, %pcrel_lo(.Ltx_format_hi)
    c.swsp ra, 12(sp)              /* Save the wrapper's incoming link. */
    native_call __native_txcheck_diag /* fba0 -> 48f4; link fba4. */
    c.lw a0, 8(s0)
    native_call __native_txcheck      /* fba6 -> e30e; link fbaa. */
    c.lwsp ra, 12(sp)
    c.lwsp s0, 8(sp)
    c.li a0, 1
    c.addi sp, 16
    c.jr ra                        /* Return to the wrapper's caller. */
    wrapper_end npu_table_1f8

    wrapper_begin npu_table_198, pkt
    c.lw a0, 8(a0)
    plain_body __native_pkt
    wrapper_end npu_table_198

    wrapper_begin npu_table_1d4, txpkt
    c.lw a0, 8(a0)
    plain_body __native_txpkt
    wrapper_end npu_table_1d4

    wrapper_begin npu_table_194, ba
    c.lw a0, 8(a0)
    plain_body __native_ba
    wrapper_end npu_table_194

    wrapper_begin npu_table_1a8, force
    lbu a0, 8(a0)
    plain_body __native_force
    wrapper_end npu_table_1a8

    .option pop
    .section .note.GNU-stack,"",@progbits
