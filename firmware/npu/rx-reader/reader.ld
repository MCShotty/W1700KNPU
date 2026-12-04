OUTPUT_ARCH(riscv)
ENTRY(w1700k_rx_read)
rxr_enqueue = 0x8400ac30;
rxr_release = 0x84004d0e;
rxr_diagnostic = 0x840048f4;
SECTIONS {
    .rx_reader 0x84054400 : {
        KEEP(*(.text.w1700k_rx_read))
        *(.text .text.*)
        *(.rodata .rodata.*)
    }
    /DISCARD/ : { *(.comment) *(.note*) }
}
ASSERT(w1700k_rx_read == ADDR(.rx_reader), "reader entry")
ASSERT(SIZEOF(.rx_reader) <= 0x1c00, "reader extent before next occupied component")
