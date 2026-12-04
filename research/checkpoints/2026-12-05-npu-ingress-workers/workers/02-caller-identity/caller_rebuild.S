/* Reviewed complete routines, s2:16–29 and s3:21–36.
 * Linked only for complete-byte comparison at the original virtual addresses.
 */
    .option norelax
    .section .text.audit_b928,"ax",@progbits
    .p2align 1
    .global audit_b928
    .type audit_b928,@function
audit_b928:
    .option rvc
    c.addi sp,-16
    c.li a0,1
    c.swsp ra,12(sp)
    .option norvc
    jal ra,audit_getter_target
    .option rvc
    c.mv a5,a0
    c.lwsp ra,12(sp)
    .option norvc
    auipc a4,0xba8f7
    sw a5,0x7c6(a4)
    .option rvc
    c.mv a1,a0
    .option norvc
    auipc a0,0x11
    addi a0,a0,-0x2b8
    .option rvc
    c.addi sp,16
    .option norvc
    jal zero,audit_log_target
    .size audit_b928,.-audit_b928

    .section .text.audit_baae,"ax",@progbits
    .p2align 1
    .global audit_baae
    .type audit_baae,@function
audit_baae:
    .option rvc
    c.addi sp,-16
    c.li a0,0x19
    c.swsp ra,12(sp)
    .option norvc
    jal ra,audit_getter_target
    auipc a5,0xba8f6
    sw a0,0x484(a5)
    .option rvc
    c.lui a5,8
    c.add a5,a0
    .option norvc
    addi a4,zero,0xfe
.Lfill:
    .option rvc
    c.sw a4,0(a0)
    c.addi a0,16
    .option norvc
    bne a5,a0,.Lfill
    .option rvc
    c.lwsp ra,12(sp)
    c.addi sp,16
#if AUDIT_RET32
    .option norvc
    jalr zero,ra,0
#else
    c.jr ra
#endif
    .size audit_baae,.-audit_baae
