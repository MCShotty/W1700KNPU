OUTPUT_ARCH(riscv)
ENTRY(w19_rx_id_pop_4c16)
SECTIONS {
    .pop_target 0x84055bf2 : { KEEP(*(.pop_target)) }
    .id_pop 0x84057000 : { *(.text .text.*) }
}
ASSERT(SIZEOF(.pop_target) == 4, "startup target must remain one instruction")
ASSERT(w19_rx_id_pop_4c16 == ADDR(.id_pop), "entry must match the LUI page")
ASSERT(SIZEOF(.id_pop) > 0 && SIZEOF(.id_pop) <= 0x100, "ID pop escaped its window")
