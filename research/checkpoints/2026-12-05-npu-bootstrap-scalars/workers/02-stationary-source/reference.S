/* Static original-form reference only (native listings s2 and s3).
 * The error arm is included for byte comparison, not for execution.
 * Build for RV32IMAC/ILP32 and link with reference.ld; this is not firmware
 * to load or run. Keep full-width instructions out of RVC alias selection.
 */
    .option push
    .option norelax

    .section .sc_force,"ax",@progbits
    .option rvc
    .p2align 1
    .globl w30_force
    .type w30_force,@function
w30_force:
    c.addi  sp, -0x10
    .option norvc
    auipc   a5, 0xba8f5
    sb      a0, -0x58(a5)
    .option rvc
    c.swsp  s0, 0x8(sp)
    c.swsp  ra, 0xc(sp)
    .option norvc
    auipc   a5, 0xba8f5
    lbu     a5, -0x64(a5)
    auipc   s0, 0xba8f5
    addi    s0, s0, -0x6c
    auipc   a1, 0xf
    addi    a1, a1, -0x138
    .option rvc
    c.beqz  a5, .Lforce_print
    .option norvc
    auipc   a1, 0xf
    addi    a1, a1, -0x14a
.Lforce_print:
    auipc   a0, 0xf
    addi    a0, a0, -0x142
    jal     ra, __w30_stock_log
    lbu     a5, 0(s0)
    lbu     a5, 0(s0)
    .option rvc
    c.li    a4, 1
    .option norvc
    bltu    a4, a5, .Lforce_wrong
    .option rvc
    c.lwsp  ra, 0xc(sp)
    c.lwsp  s0, 0x8(sp)
    c.addi  sp, 0x10
    c.jr    ra
.Lforce_wrong:
    c.lwsp  s0, 0x8(sp)
    c.lwsp  ra, 0xc(sp)
    .option norvc
    auipc   a0, 0xf
    addi    a0, a0, -0x154
    .option rvc
    c.addi  sp, 0x10
    .option norvc
    jal     zero, __w30_stock_log
    .size w30_force, .-w30_force

    .section .sc_band0,"ax",@progbits
    .option rvc
    .p2align 1
    .globl w30_band0
    .type w30_band0,@function
w30_band0:
    c.lui   a2, 0x2
    .option norvc
    addi    a2, a2, 0x32b
    auipc   a1, 0xe
    addi    a1, a1, 0x492
    auipc   a0, 0xf
    addi    a0, a0, -0x246
    jal     zero, __w30_stock_log
    .size w30_band0, .-w30_band0

    .option pop
