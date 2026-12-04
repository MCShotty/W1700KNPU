OUTPUT_ARCH(riscv)
ENTRY(rxp_consume)
rxp_publish = 0x8400f8be;
rxp_free = 0x84004d0e;
rxp_defer_site = 0x8400a5b6;
SECTIONS {
    .rx_primary 0x84055200 : {
        KEEP(*(.text.rxp_consume))
        *(.text .text.*)
    }
    /DISCARD/ : { *(.comment) *(.note*) }
}
ASSERT(rxp_consume == ADDR(.rx_primary), "primary public function entry")
ASSERT(SIZEOF(.rx_primary) <= 0xe00, "next occupied component")
