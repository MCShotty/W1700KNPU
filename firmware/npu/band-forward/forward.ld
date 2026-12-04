OUTPUT_ARCH(riscv)
ENTRY(w23_band_forward)
SECTIONS {
    .forward_call 0x84009eb6 : { KEEP(*(.forward_call)) }
    .forward_text 0x84057400 : { *(.text .text.*) }
    .forward_constants ALIGN(4) : { *(.rodata .rodata.* .srodata .srodata.*) }
}
ASSERT(SIZEOF(.forward_call) == 4, "forward return address changed")
ASSERT(w23_band_forward == ADDR(.forward_text) && SIZEOF(.forward_text) > 0, "unexpected code entry")
ASSERT(ADDR(.forward_constants) + SIZEOF(.forward_constants) <= 0x84058000, "band writer exceeds available window")
