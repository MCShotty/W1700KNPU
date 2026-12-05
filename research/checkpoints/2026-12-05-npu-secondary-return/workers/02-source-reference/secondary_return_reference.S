/* s2: unchanged public secondary return, [0x84004d0e, 0x84004d80). */
    .section .text.secondary_return_reference,"ax",@progbits
    .option push
    .option norelax
    .option rvc
    .p2align 1
    .globl secondary_return_reference
    .type secondary_return_reference,@function
secondary_return_reference:
    c.addi  sp, -16
    c.swsp  s0, 8(sp)
    c.mv    s0, a0
    .option norvc
.Lacquire_arg:                     # 0x84004d14
    auipc   a0, %pcrel_hi(w27_descriptor)
    addi    a0, a0, %pcrel_lo(.Lacquire_arg)
    .option rvc
    c.swsp  ra, 12(sp)
    .option norvc
    jal     ra, w27_native_acquire # 0x84004d1e; link = 0x84004d22
    addi    a5, gp, 0x7e0          # Original instruction, not a redirect.
    .option rvc
    c.lw    a3, 0(a5)
    .option norvc
    addi    a4, gp, 0x7e4
    lhu     a5, 0x7d8(gp)
    .option rvc
    c.lw    a4, 0(a4)
    .option norvc
    slli    a2, a5, 1
    .option rvc
    c.add   a3, a2
    .option norvc
.Lstats_ptr:                      # 0x84004d38
    auipc   a2, %pcrel_hi(w27_stats_pointer)
    addi    a2, a2, %pcrel_lo(.Lstats_ptr)
    .option rvc
    c.lw    a2, 0(a2)
    c.addi  a4, 1
    .option norvc
    sh      s0, 0(a3)
    .option rvc
    c.addi  a5, 1
    c.slli  a5, 16
    .option norvc
    sw      a4, 0x7e4(gp)
    .option rvc
    c.srli  a5, 16
    c.beqz  a2, .Lmask
    c.lw    a4, 0x18(a2)
    c.addi  a4, 1
    c.sw    a4, 0x18(a2)
.Lmask:                           # 0x84004d5a
    c.lui   a4, 4
    .option norvc
    sub     a4, a5, a4
    sltu    a4, zero, a4
    sub     a4, zero, a4           # neg a4,a4; leave it 32-bit
    .option rvc
    c.lwsp  s0, 8(sp)
    c.lwsp  ra, 12(sp)
    c.and   a5, a4
    .option norvc
    sh      a5, 0x7d8(gp)
.Lrelease_arg:                    # 0x84004d72
    auipc   a0, %pcrel_hi(w27_descriptor)
    addi    a0, a0, %pcrel_lo(.Lrelease_arg)
    .option rvc
    c.addi  sp, 16
    .option norvc
    jal     zero, w27_native_release # 0x84004d7c; caller's ra survives
    .size secondary_return_reference, .-secondary_return_reference
    .option pop
