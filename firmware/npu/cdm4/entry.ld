OUTPUT_ARCH(riscv)
ENTRY(w1700k_cdm4_forward)
w1700k_cdm4_log = 0x840048f4;
w1700k_cdm4_resume = 0x84009eba;
SECTIONS
{
    .cdm4 0x84055000 : {
        KEEP(*(.cdm4.entry))
        *(.text .text.*)
        *(.rodata .rodata.*)
    }
    .cdm4_submit 0x84055600 : { KEEP(*(.cdm4.submit)) }
    .cdm4_index 0x84110000 (NOLOAD) : { KEEP(*(.cdm4.index)) }
    /DISCARD/ : { *(.comment .note* .eh_frame*) }
}
ASSERT(w1700k_cdm4_forward == 0x84055000, "Bad CDM4 entry point")
ASSERT(ADDR(.cdm4) + SIZEOF(.cdm4) <= ADDR(.cdm4_submit), "CDM4 entry overlap")
ASSERT(w1700k_cdm4_submit == 0x84055600, "CDM4 handoff moved")
ASSERT(ADDR(.cdm4_submit) + SIZEOF(.cdm4_submit) <= 0x84056000, "CDM4 exceeds reserved page")
ASSERT(w1700k_cdm4_index == 0x84110000, "Bad CDM4 directory base")
ASSERT(SIZEOF(.cdm4_index) == 0x40000, "Bad CDM4 directory size")
