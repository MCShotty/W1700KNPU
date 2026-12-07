OUTPUT_ARCH(riscv)
ENTRY(w31_first)
w31_resident_declaration = 0x3e90469c;
w31_wait = 0x84004f0e; w31_span = 0x84004f1a;
SECTIONS {
    .rw_first 0x84004f0a : { KEEP(*(.rw_first)) }
    .rw_retry 0x84004f16 : { KEEP(*(.rw_retry)) }
    .rw_route 0x8405d000 : { KEEP(*(.rw_route)) }
    .rw_text ALIGN(4) : { *(.text .text.*) }
}
ASSERT(SIZEOF(.rw_first)==4 && SIZEOF(.rw_retry)==4, "incorrect original decision extents")
ASSERT(ADDR(.rw_text)+SIZEOF(.rw_text)<=0x8405d800, "resource reader exceeds reservation")
