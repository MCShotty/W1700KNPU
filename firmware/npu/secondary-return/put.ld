OUTPUT_ARCH(riscv)
ENTRY(w27_hook)
w27_original_next = 0x84004d26;
w27_native_mask = 0x84004d5a;
SECTIONS {
    .put_hook 0x84004d22 : { KEEP(*(.put_hook)) }
    .put_select 0x84059800 : { KEEP(*(.put_select)) }
    .put_text ALIGN(4) : { *(.text .text.*) }
}
ASSERT(SIZEOF(.put_hook) == 4 && SIZEOF(.put_select) == 28, "wrong hook or selector extent")
ASSERT(ADDR(.put_text) == w27_put_owned && ADDR(.put_text) == 0x8405981c, "C entry moved")
ASSERT(ADDR(.put_text) + SIZEOF(.put_text) <= 0x84059c00, "secondary return exceeds window")
