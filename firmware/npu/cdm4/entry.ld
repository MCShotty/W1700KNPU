OUTPUT_ARCH(riscv)
ENTRY(w1700k_cdm4_forward)
w1700k_native_band_forward = 0x8400f1ea;
w1700k_cdm4_resume = 0x84009eba;
SECTIONS
{
    .cdm4 0x84055000 : {
        KEEP(*(.cdm4.entry))
        *(.text .text.*)
        *(.rodata .rodata.*)
    }
    .cdm4_index 0x84110000 (NOLOAD) : { KEEP(*(.cdm4.index)) }
    /DISCARD/ : { *(.comment .note* .eh_frame*) }
}
ASSERT(w1700k_cdm4_forward == 0x84055000, "Bad CDM4 entry point")
ASSERT(SIZEOF(.cdm4) <= 4096, "CDM4 code exceeds its reserved page")
ASSERT(w1700k_cdm4_index == 0x84110000, "Bad CDM4 directory base")
ASSERT(SIZEOF(.cdm4_index) == 0x40000, "Bad CDM4 directory size")
