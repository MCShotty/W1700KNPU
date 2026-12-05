OUTPUT_ARCH(riscv)
ENTRY(w25_after_acquire)
w25_original_next = 0x84004bae;
w25_original_epilogue = 0x84004c04;
SECTIONS {
    .return_hook 0x84004baa : { KEEP(*(.return_hook)) }
    .return_select 0x84058c00 : { KEEP(*(.return_select)) }
    .return_text ALIGN(4) : { *(.text .text.*) }
}
ASSERT(SIZEOF(.return_hook) == 4, "only replace the first full word after acquire")
ASSERT(SIZEOF(.return_select) == 24, "unexpected selection and return glue")
ASSERT(w25_put_owned == ADDR(.return_text), "C entry not first")
ASSERT(ADDR(.return_text) + SIZEOF(.return_text) <= 0x84059000, "ID return exceeds its checked window")
