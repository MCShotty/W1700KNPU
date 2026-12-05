/* Stationary RV32IMAC reference, 0x84004b96..0x84004c16 (end exclusive).
 * The standalone linker script in README.md supplies the original VMA
 * and the absolute symbols. This file contains only the native put body.
 */
    .section .text.put_reference,"ax",@progbits
    .option push
    .option norelax
    .option rvc
    .p2align 1
    .globl put_reference
    .type put_reference,@function
put_reference:
    c.addi sp, -16
    c.swsp s0, 8(sp)
    c.mv   s0, a0                  # Save ID across acquire.

    .option norvc
.Lacquire_arg:                      # 0x84004b9c
    auipc  a0, %pcrel_hi(w25_id_lock)
    addi   a0, a0, %pcrel_lo(.Lacquire_arg)
    .option rvc
    c.swsp ra, 12(sp)
    .option norvc
    jal    ra, w25_native_acquire # 0x84004ba6; link = 0x84004baa
    lhu    a3, 0x7ec(gp)          # 0x84004baa; original first word after acquire
    addi   a5, gp, -0x7e8
    .option rvc
    c.lw   a5, 0(a5)              # Capacity (word).
    .option norvc
    addi   a4, a3, 1
    addi   a2, gp, 0x7dc
    .option rvc
    c.lw   a1, 0(a2)              # Table base pointer.
    c.slli a4, 16
    c.srli a4, 16

    .option norvc
.Lload_total:                       # 0x84004bc2
    auipc  a2, %pcrel_hi(w25_id_total)
    addi   a2, a2, %pcrel_lo(.Lload_total)
    .option rvc
    c.lw   a2, 0(a2)
    .option norvc
    sub    a5, a4, a5
    .option rvc
    c.slli a3, 1
    c.add  a3, a1                 # Table base + 2 * old cursor.
    .option norvc
    sltu   a5, zero, a5
.Lload_stats_ptr:                   # 0x84004bd8
    auipc  a1, %pcrel_hi(w25_id_stats_ptr)
    addi   a1, a1, %pcrel_lo(.Lload_stats_ptr)
    sub    a5, zero, a5           # Native neg; zero mask on cursor wrap.
    .option rvc
    c.lw   a1, 0(a1)
    c.and  a4, a5

    .option norvc
    sh     s0, 0(a3)              # Publish ID halfword, then total, then cursor.
    addi   a3, a2, 1
.Lstore_total:                      # 0x84004bf0; its own AUIPC anchor
    auipc  a5, %pcrel_hi(w25_id_total)
    sw     a3, %pcrel_lo(.Lstore_total)(a5)
    sh     a4, 0x7ec(gp)
    .option rvc
    c.beqz a1, .Lepilogue
    c.lw   a5, 0x4c(a1)
    c.addi a5, 1
    c.sw   a5, 0x4c(a1)

.Lepilogue:                         # 0x84004c04
    c.lwsp s0, 8(sp)
    c.lwsp ra, 12(sp)
    .option norvc
.Lrelease_arg:                     # 0x84004c08
    auipc  a0, %pcrel_hi(w25_id_lock)
    addi   a0, a0, %pcrel_lo(.Lrelease_arg)
    .option rvc
    c.addi sp, 16
    .option norvc
    jal    zero, w25_native_release # 0x84004c12; no link, caller's ra is intact
    .size put_reference, .-put_reference
    .option pop
