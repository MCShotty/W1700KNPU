OUTPUT_ARCH(riscv)
ENTRY(w34_primary_hook)
w34_secondary_unlock = 0x84004df6;
SECTIONS {
    .pop_pri_hook 0x84004c16 : { KEEP(*(.pop_pri_hook)) }
    .pop_sec_hook 0x84004d9a : { KEEP(*(.pop_sec_hook)) }
    .pop_routes   0x8405e000 : { KEEP(*(.pop_routes)) }
    .pop_text     ALIGN(4)   : { *(.text .text.*) }
}
ASSERT(SIZEOF(.pop_pri_hook)==4 && SIZEOF(.pop_sec_hook)==4, "incorrect W34 hook extents")
ASSERT(ADDR(.pop_text)+SIZEOF(.pop_text)<=0x8405e800, "runtime pops exceed reservation")
