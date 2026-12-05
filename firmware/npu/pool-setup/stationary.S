/* Stock and W27 comparison builds use the same assembly at the same public addresses. */
.option push
.option rvc
.option norelax
.macro go target
    .option push
    .option norvc
    jal zero, \target
    .option pop
.endm
.macro fixed target, old:vararg
#if defined(W28_STOCK) || defined(W28_PARENT)
    \old
#else
    go \target
#endif
.endm
.macro fill target, old:vararg
#ifdef W28_STOCK
    \old
#else
    go \target
#endif
.endm

.section .setup_leaf,"ax",@progbits
.globl w28_standalone
.type w28_standalone,@function
w28_standalone:
    fixed w28_stand_route, auipc a2, 0xba8fd
    addi a2, a2, -0x130
    c.li a1, 28
    auipc a3, 0xba8fd
    addi a3, a3, -0x12e
    c.sw a1, 0(a2)
    sw zero, 4(a2)
    c.li a2, 29
    auipc a4, 0xba8fd
    addi a4, a4, -0x12e
    c.sw a2, 0(a3)
    sw zero, 4(a3)
    c.li a3, 19
    auipc a5, 0xba8fd
    addi a5, a5, -0x132
    c.sw a3, 0(a4)
    sw zero, 4(a4)
    c.li a4, 20
    c.sw a4, 0(a5)
    sw zero, 4(a5)
    c.jr ra
.size w28_standalone, .-w28_standalone

.section .setup_builder,"ax",@progbits
.globl w28_builder
.type w28_builder,@function
w28_builder:
    .set .Lgetter, w28_builder + 0x38a
    c.li a5, 28
    fixed w28_boot_route, auipc a4, 0xba8fd
    sw a5, -0x2dc(a4)
    auipc a5, 0xba8fd
    sw zero, -0x2e0(a5)
    c.li a5, 29
    auipc a4, 0xba8fd
    sw a5, -0x2e2(a4)
    auipc a5, 0xba8fd
    sw zero, -0x2e6(a5)
    c.li a5, 19
    auipc a4, 0xba8fd
    sw a5, -0x2e4(a4)
    auipc a5, 0xba8fd
    sw zero, -0x2e8(a5)
    c.li a5, 20
    c.addi sp, -16
    addi a0, zero, 0x8a
    auipc a4, 0xba8fd
    sw a5, -0x2f0(a4)
    c.swsp ra, 12(sp)
    auipc a5, 0xba8fd
    sw zero, -0x2f6(a5)
    c.swsp s0, 8(sp)
    c.jal .Lgetter
    fixed w28_small_ptr_route, sw a0, 0x7e0(gp)
    c.li a5, 0
    c.lui a4, 4
.Lsmall:
    fill w26_small_fill_route, sh a5, 0(a0)
    c.addi a5, 1
    c.addi a0, 2
    bne a5, a4, .Lsmall
    c.li a0, 0x12
    auipc a5, 0xba8fd
    fixed w28_small_clear_route, sh zero, -0x33c(a5)
    sh zero, 0x7d8(gp)
    c.jal .Lgetter
    fixed w28_regular_ptr_route, sw a0, 0x7dc(gp)
    c.li a5, 0
    c.lui a4, 7
.Lregular:
    fill w26_regular_fill_route, sh a5, 0(a0)
    c.addi a5, 1
    c.addi a0, 2
    bne a5, a4, .Lregular
    auipc s0, 0xba8ff
    addi s0, s0, 0x79a
    c.lw a5, 0(s0)
    c.bnez a5, .Lspan
.Lwait:
    addi a0, zero, 100
    .option push
    .option norvc
    jal ra, w28_native_delay
    .option pop
    c.lw a5, 0(s0)
    c.beqz a5, .Lwait
.Lspan:
    c.lui a4, 0xe
    c.add a4, a5
.Lzero:
    fill w26_zero_fill_route, sh zero, 0(a5)
    c.addi a5, 2
    bne a4, a5, .Lzero
    c.li a0, 0x1d
    c.jal .Lgetter
    c.lwsp ra, 12(sp)
    c.lwsp s0, 8(sp)
    auipc a5, 0xba8fd
    fixed w28_finish_route, sw a0, -0x370(a5)
    auipc a5, 0xba8fd
    sh zero, -0x384(a5)
    sh zero, 0x7ec(gp)
    c.li a0, 0
    c.addi sp, 16
    c.jr ra
.size w28_builder, .-w28_builder
.option pop
