OUTPUT_ARCH(riscv)
ENTRY(w26_small_hook)
w26_small_done = 0x84004ede;
w26_regular_done = 0x84004f02;
w26_zero_done = 0x84004f28;
w26_reset_done = 0x84004e4e;
SECTIONS {
    .hook_reset 0x84004e42 : { KEEP(*(.hook_reset)) }
    .hook_small 0x84004ed2 : { KEEP(*(.hook_small)) }
    .hook_regular 0x84004ef6 : { KEEP(*(.hook_regular)) }
    .hook_zero 0x84004f1e : { KEEP(*(.hook_zero)) }
    .pool_routes 0x84059000 : { KEEP(*(.pool_routes)) }
    .pool_text ALIGN(4) : { *(.text .text.*) }
}
ASSERT(SIZEOF(.hook_reset)==4 && SIZEOF(.hook_small)==4 && SIZEOF(.hook_regular)==4 && SIZEOF(.hook_zero)==4, "wrong replacement widths")
ASSERT(ADDR(.pool_text)+SIZEOF(.pool_text)<=0x84059800, "exceeded table service window")
