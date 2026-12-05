OUTPUT_ARCH(riscv)
ENTRY(w24_public_rx)
native_pop_id = 0x84004c16;
native_put_id = 0x84004b96;
native_empty_diag = 0x8400bad6;
w23_band_forward = 0x84057400;
w23_band_publish = 0x84057200;
w24_native_after_first = 0x84009da8;
SECTIONS {
    .outer_entry 0x84009da4 : { KEEP(*(.outer_entry)) }
    .outer_dispatch 0x84058800 : { KEEP(*(.outer_dispatch)) }
    .outer_text ALIGN(4) : { *(.text .text.*) }
}
ASSERT(SIZEOF(.outer_entry) == 4, "one 32-bit public instruction only")
ASSERT(SIZEOF(.outer_dispatch) == 20, "unexpected dispatch shape")
ASSERT(w24_rx_service == ADDR(.outer_text), "service entry moved")
ASSERT(ADDR(.outer_text) + SIZEOF(.outer_text) <= 0x84058c00, "service page exceeded")
