OUTPUT_ARCH(riscv)
ENTRY(w1700k_stage_enter)
rxs_publish = 0x8400f8be;
rxs_free = 0x84004d0e;
rxs_worker_tail = 0x8400e636;
SECTIONS {
    .rx_consumer 0x84054b00 : {
        KEEP(*(.stage_enter))
        *(.text .text.*)
    }
    /DISCARD/ : { *(.comment) *(.note*) }
}
ASSERT(w1700k_stage_enter == ADDR(.rx_consumer), "staging bridge entry")
ASSERT(SIZEOF(.rx_consumer) <= 0x1500, "next occupied component")
