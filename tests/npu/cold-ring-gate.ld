ENTRY(w1700k_cold_ring_gate)
SECTIONS {
    .cold_ring 0x84047000 : {
        KEEP(*(.cold_ring_entry)) *(.cold_ring_text) *(.text .text.*) *(.rodata .rodata.*)
    }
    ASSERT(w1700k_cold_ring_gate == ADDR(.cold_ring), "wrong cold ring entry")
    ASSERT(SIZEOF(.cold_ring) <= 4096, "cold ring code overlaps bridge reservation")
    .unexpected : { *(.data .data.* .sdata .sdata.* .bss .bss.* .sbss .sbss.*) *(COMMON) }
    ASSERT(SIZEOF(.unexpected) == 0, "cold ring state must be on the coordinator stack")
    /DISCARD/ : { *(.comment .note.* .eh_frame .riscv.attributes) }
}
