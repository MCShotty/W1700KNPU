/* s2: native RV32IMAC leaf [0x84004ccc, 0x84004d0e). */
    .section .text.leaf_reference,"ax",@progbits
    .option push
    .option norelax
    .option rvc
    .p2align 1
    .globl leaf_reference
    .type leaf_reference,@function
leaf_reference:
    .option norvc
.Lb9c:                             # 0x84004ccc
    auipc a2, %pcrel_hi(leaf_desc_28)
    addi  a2, a2, %pcrel_lo(.Lb9c)
    .option rvc
    c.li  a1, 28
    .option norvc
.Lba8:                             # 0x84004cd6
    auipc a3, %pcrel_hi(leaf_desc_29)
    addi  a3, a3, %pcrel_lo(.Lba8)
    .option rvc
    c.sw  a1, 0(a2)
    .option norvc
    sw    zero, 4(a2)
    .option rvc
    c.li  a2, 29
    .option norvc
.Lbb8:                             # 0x84004ce6
    auipc a4, %pcrel_hi(leaf_desc_19)
    addi  a4, a4, %pcrel_lo(.Lbb8)
    .option rvc
    c.sw  a2, 0(a3)
    .option norvc
    sw    zero, 4(a3)
    .option rvc
    c.li  a3, 19
    .option norvc
.Lbc4:                             # 0x84004cf6
    auipc a5, %pcrel_hi(leaf_desc_20)
    addi  a5, a5, %pcrel_lo(.Lbc4)
    .option rvc
    c.sw  a3, 0(a4)
    .option norvc
    sw    zero, 4(a4)
    .option rvc
    c.li  a4, 20
    c.sw  a4, 0(a5)
    .option norvc
    sw    zero, 4(a5)
    .option rvc
    c.jr  ra                       # 0x84004d0c (native ret)
    .size leaf_reference, .-leaf_reference
    .option pop
