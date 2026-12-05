OUTPUT_ARCH(riscv)
ENTRY(w28_builder)
w28_native_delay = 0x8400420a;
w26_small_fill_route = 0x84059000;
w26_regular_fill_route = 0x840590a0;
w26_zero_fill_route = 0x84059140;
w28_stand_join = 0x84004d0c;
w28_boot_join = 0x84004ec6;
w28_small_ptr_join = 0x84004ece;
w28_small_clear_join = 0x84004eec;
w28_regular_ptr_join = 0x84004ef2;
w28_finish_join = 0x84004f44;
SECTIONS {
    .setup_leaf 0x84004ccc : { KEEP(*(.setup_leaf)) }
    .setup_builder 0x84004e76 : { KEEP(*(.setup_builder)) }
    .setup_routes 0x8405b000 : { KEEP(*(.setup_routes)) }
    .setup_text ALIGN(4) : { *(.text .text.*) }
}
ASSERT(SIZEOF(.setup_leaf) == 66 && SIZEOF(.setup_builder) == 212, "stationary public spans changed")
ASSERT(ADDR(.setup_text) + SIZEOF(.setup_text) <= 0x8405b800, "pool setup exceeds its reservation")
