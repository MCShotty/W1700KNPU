OUTPUT_ARCH(riscv)
ENTRY(w1700k_cdm4_forward)
w1700k_native_band_forward = 0x8400f1ea;
SECTIONS
{
    .cdm4 0x84055000 : {
        KEEP(*(.cdm4.entry))
        *(.text .text.*)
        *(.rodata .rodata.*)
    }
    /DISCARD/ : { *(.comment .note* .eh_frame*) }
}
ASSERT(w1700k_cdm4_forward == 0x84055000, "Bad CDM4 entry point")
ASSERT(SIZEOF(.cdm4) <= 4096, "CDM4 code exceeds its reserved page")
