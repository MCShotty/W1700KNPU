/* Standalone inspection link; no resident firmware or data is included. */
OUTPUT_FORMAT("elf32-littleriscv")
OUTPUT_ARCH(riscv)
ENTRY(w19_b928)

PHDRS
{
    code_b928 PT_LOAD FLAGS(5);
    code_baae PT_LOAD FLAGS(5);
}

SECTIONS
{
    .anchor.b928 0x8400b928 : { KEEP(*(.text.anchor.b928)) } :code_b928
    .anchor.baae 0x8400baae : { KEEP(*(.text.anchor.baae)) } :code_baae

    anchor_lookup_5200         = ABSOLUTE(0x84005200);
    anchor_diag_48f4            = ABSOLUTE(0x840048f4);
    anchor_pcie_desc_base_word = ABSOLUTE(0x3e9030fc);
    anchor_pcie_desc_format    = ABSOLUTE(0x8401c688);
    anchor_rx_buffer_base_word = ABSOLUTE(0x3e901f3c);

    ASSERT(ADDR(.anchor.b928) == 0x8400b928, "b928: wrong VMA")
    ASSERT(ADDR(.anchor.baae) == 0x8400baae, "baae: wrong VMA")
    ASSERT(w19_b928 == ADDR(.anchor.b928) && SIZEOF(.anchor.b928) == 0x26, "b928: wrong extent")
    ASSERT(w19_baae == ADDR(.anchor.baae) && SIZEOF(.anchor.baae) == 0x28, "baae: wrong extent")
}
