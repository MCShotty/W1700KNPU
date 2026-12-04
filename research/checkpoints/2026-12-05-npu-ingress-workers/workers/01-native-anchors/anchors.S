/* Original bootstrap anchors. See anchors.ld for their resident dependencies. */
    .option push
    .option rvc
    .option norelax

    .section .text.anchor.b928,"ax",@progbits
    .p2align 1
    .globl w19_b928
    .type w19_b928, @function
w19_b928:
    c.addi  sp, -16
    c.li    a0, 1
    c.swsp  ra, 12(sp)
    /* Typed J-format JAL, not a compressed alias: PC b92e, link b932. */
    .insn j JAL, ra, anchor_lookup_5200
    c.mv    a5, a0
    c.lwsp  ra, 12(sp)
.Ldesc_hi:
    auipc   a4, %pcrel_hi(anchor_pcie_desc_base_word)
    sw      a5, %pcrel_lo(.Ldesc_hi)(a4)
    c.mv    a1, a0
.Lfmt_hi:
    auipc   a0, %pcrel_hi(anchor_pcie_desc_format)
    addi    a0, a0, %pcrel_lo(.Lfmt_hi)
    c.addi  sp, 16
    /* PCIE_TOTAL_DESC_BASE=%x\n; the diagnostic returns to our caller. */
    .insn j JAL, zero, anchor_diag_48f4
    .size w19_b928, .-w19_b928

    .section .text.anchor.baae,"ax",@progbits
    .p2align 1
    .globl w19_baae
    .type w19_baae, @function
w19_baae:
    c.addi  sp, -16
    c.li    a0, 0x19
    c.swsp  ra, 12(sp)
    /* PC bab4, link bab8. */
    .insn j JAL, ra, anchor_lookup_5200
.Lbuf_hi:
    auipc   a5, %pcrel_hi(anchor_rx_buffer_base_word)
    sw      a0, %pcrel_lo(.Lbuf_hi)(a5)
    c.lui   a5, 0x8
    c.add   a5, a0                     /* exclusive end = base + 0x8000 */
    addi    a4, zero, 0xfe
.Lmark:
    c.sw    a4, 0(a0)                  /* one word per 16-byte slot */
    c.addi  a0, 16
    bne     a5, a0, .Lmark
    c.lwsp  ra, 12(sp)
    c.addi  sp, 16
    c.jr    ra                         /* a0 still holds the end */
    .size w19_baae, .-w19_baae

    .option pop
