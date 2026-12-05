/* Stationary public RV32IMAC reinitializer: [0x84004e1c, 0x84004e76).
 * Link at its native VMA with the absolute symbols in README.md.
 * This reference contains only the caller; neither helper is defined here.
 */
    .section .text.reinit_reference,"ax",@progbits
    .option push
    .option norelax
    .option rvc
    .p2align 1
    .globl reinit_reference
    .type reinit_reference,@function
reinit_reference:
    c.addi sp, -16

    .option norvc
.Lacquire_a:                       # 0x84004e1e
    auipc  a0, %pcrel_hi(w26_reinit_desc_a)
    addi   a0, a0, %pcrel_lo(.Lacquire_a)
    .option rvc
    c.swsp ra, 12(sp)
    .option norvc
    jal    ra, w26_native_acquire  # 0x84004e28 -> 0x840064b4; ra = 0x84004e2c
.Lacquire_b:                       # 0x84004e2c
    auipc  a0, %pcrel_hi(w26_reinit_desc_b)
    addi   a0, a0, %pcrel_lo(.Lacquire_b)
    jal    ra, w26_native_acquire  # 0x84004e34 -> 0x840064b4; ra = 0x84004e38

    addi   a5, gp, 0x7e0
    .option rvc
    c.lw   a4, 0(a5)               # This table's resident word pointer.
    c.lui  a3, 0x4                 # Exclusive bound: 0x4000 entries.
    c.li   a5, 0
    .option norvc
.Lfill:                            # 0x84004e42
    sh     a5, 0(a4)
    .option rvc
    c.addi a5, 1
    c.addi a4, 2
    .option norvc
    bne    a5, a3, .Lfill          # 0x84004e4a; 32-bit back edge.

.Lrelease_a:                       # 0x84004e4e
    auipc  a0, %pcrel_hi(w26_reinit_desc_a)
    addi   a0, a0, %pcrel_lo(.Lrelease_a)
.Lclear_cursor:                   # 0x84004e56; separate AUIPC anchor for SH.
    auipc  a5, %pcrel_hi(w26_reinit_cursor)
    sh     zero, %pcrel_lo(.Lclear_cursor)(a5)
    sh     zero, 0x7d8(gp)
    jal    ra, w26_native_release  # 0x84004e62 -> 0x8400651c; ra = 0x84004e66

    .option rvc
    c.lwsp ra, 12(sp)
    .option norvc
.Lrelease_b:                       # 0x84004e68
    auipc  a0, %pcrel_hi(w26_reinit_desc_b)
    addi   a0, a0, %pcrel_lo(.Lrelease_b)
    .option rvc
    c.addi sp, 16
    .option norvc
    jal    zero, w26_native_release # 0x84004e72; tail with the caller's ra.
    .size reinit_reference, .-reinit_reference
    .option pop
