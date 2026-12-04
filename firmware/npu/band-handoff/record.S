/* Original frame: sp+8 packet, sp+12 length; a6 record, a0 outer descriptor.
 * t1 and t3 are input words 0 and 2. Keep every live register at the join. */
.option push
.option rvc
.option norelax
.section .band_record,"ax",@progbits
.globl w23_band_record
.type w23_band_record,@function
w23_band_record:
    srli a3, t3, 31
    srli a4, t3, 24
    c.slli a3, 2
    c.slli s3, 16
    andi a4, a4, 127
    c.slli a7, 8
    or a3, a3, s3
    or a4, a4, a7
    lui a1, 0x210
    c.or a4, a1
    srli a5, t1, 14
    ori a3, a3, 0x180
    sw a4, 0x24(a6)
    andi a5, a5, 0x7ff
    sw a3, 0x20(a6)
    li a4, 0x7ff
    /* Cross-section targets are in range; keep the original short encodings. */
    .reloc ., R_RISCV_BRANCH, w23_band_special
    beq a5, a4, 0
    c.slli a5, 16
    ori a5, a5, 8
.globl w23_record_tail
w23_record_tail:
    c.lwsp a4, 12(sp)
    sw a5, 0x28(a6)
    c.lwsp a5, 8(sp)
    slli s1, a4, 20
    c.srli s1, 20
    slli a1, a6, 3
    sw a5, 0x30(a6)
    sw s1, 0x34(a6)
    c.srli a1, 3
.size w23_band_record, .-w23_band_record

.section .band_special,"ax",@progbits
.globl w23_band_special
.type w23_band_special,@function
w23_band_special:
    lui a5, 0xfff0
    c.addi a5, 8
    .reloc ., R_RISCV_RVC_JUMP, w23_record_tail
    c.j 0
.size w23_band_special, .-w23_band_special
.option pop
