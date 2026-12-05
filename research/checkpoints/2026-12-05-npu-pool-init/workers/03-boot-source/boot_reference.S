/* Stationary RV32IMAC reference for 0x84004e76 (s2). Not a deployable entry. */
    .section .text.boot_reference,"ax",@progbits
    .option push
    .option rvc
    .option norelax
    .p2align 1
    .globl boot_reference
    .type boot_reference, @function
boot_reference:
    /* A same-section anchor keeps GAS's three c.jal targets in range at
       assembly time. It emits no code. The linker asserts its native VMA. */
    .set .Lnative_getter, boot_reference + 0x38a
    .globl w26_boot_getter_anchor
    .hidden w26_boot_getter_anchor
    .set w26_boot_getter_anchor, .Lnative_getter

    # Four synchronization descriptors; keep each AUIPC at its own PC.
    c.li    a5, 0x1c
    auipc   a4, 0xba8fd
    sw      a5, -0x2dc(a4)       # 0x3e901b9c
    auipc   a5, 0xba8fd
    sw      zero, -0x2e0(a5)     # 0x3e901ba0
    c.li    a5, 0x1d
    auipc   a4, 0xba8fd
    sw      a5, -0x2e2(a4)       # 0x3e901ba8
    auipc   a5, 0xba8fd
    sw      zero, -0x2e6(a5)     # 0x3e901bac
    c.li    a5, 0x13
    auipc   a4, 0xba8fd
    sw      a5, -0x2e4(a4)       # 0x3e901bb8
    auipc   a5, 0xba8fd
    sw      zero, -0x2e8(a5)     # 0x3e901bbc
    c.li    a5, 0x14
    c.addi  sp, -16
    addi    a0, zero, 0x8a
    auipc   a4, 0xba8fd
    sw      a5, -0x2f0(a4)       # 0x3e901bc4
    c.swsp  ra, 12(sp)
    auipc   a5, 0xba8fd
    sw      zero, -0x2f6(a5)     # 0x3e901bc8
    c.swsp  s0, 8(sp)

    c.jal   .Lnative_getter     # 0x84004ec8 -> 0x84005200, ra=0x84004eca
    sw      a0, 0x7e0(gp)
    c.li    a5, 0
    c.lui   a4, 0x4             # 0x4000 halfwords
.Lindex_secondary:              # 0x84004ed2
    sh      a5, 0(a0)
    c.addi  a5, 1
    c.addi  a0, 2
    bne     a5, a4, .Lindex_secondary

    c.li    a0, 0x12            # 0x84004ede
    auipc   a5, 0xba8fd
    sh      zero, -0x33c(a5)     # 0x3e901ba4
    sh      zero, 0x7d8(gp)
    c.jal   .Lnative_getter     # 0x84004eec -> 0x84005200, ra=0x84004eee
    sw      a0, 0x7dc(gp)
    c.li    a5, 0
    c.lui   a4, 0x7             # 0x7000 halfwords
.Lindex_regular:                # 0x84004ef6
    sh      a5, 0(a0)
    c.addi  a5, 1
    c.addi  a0, 2
    bne     a5, a4, .Lindex_regular

    auipc   s0, 0xba8ff         # 0x84004f02
    addi    s0, s0, 0x79a       # s0 = address of slot at 0x3e90469c
    c.lw    a5, 0(s0)
    c.bnez  a5, .Lpool_end
.Lwait_delay:                    # 0x84004f0e
    addi    a0, zero, 100
    .option push
    .option norvc
    jal     ra, w26_native_delay # 0x84004f12 -> 0x8400420a, ra=0x84004f16
    .option pop
    c.lw    a5, 0(s0)
    c.beqz  a5, .Lwait_delay
.Lpool_end:                      # 0x84004f1a
    c.lui   a4, 0xe             # byte count = 2 * 0x7000
    c.add   a4, a5              # end pointer
.Lclear_pool:                   # 0x84004f1e
    sh      zero, 0(a5)
    c.addi  a5, 2
    bne     a4, a5, .Lclear_pool

    c.li    a0, 0x1d            # 0x84004f28
    c.jal   .Lnative_getter     # 0x84004f2a -> 0x84005200, ra=0x84004f2c
    c.lwsp  ra, 12(sp)
    c.lwsp  s0, 8(sp)
    auipc   a5, 0xba8fd
    sw      a0, -0x370(a5)       # 0x3e901bc0
    auipc   a5, 0xba8fd
    sh      zero, -0x384(a5)     # 0x3e901bb4
    sh      zero, 0x7ec(gp)
    c.li    a0, 0
    c.addi  sp, 16
    .globl boot_reference_ret
    .hidden boot_reference_ret
boot_reference_ret:             # 0x84004f48 (s2 prints the ret alias)
    c.jr    ra
    .globl boot_reference_end
    .hidden boot_reference_end
boot_reference_end:             # 0x84004f4a, exclusive; no padding
    .size boot_reference, boot_reference_end - boot_reference
    .option pop
