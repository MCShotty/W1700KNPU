OUTPUT_ARCH(riscv)
ENTRY(w17_enter)
w17_first = w18_l2_init;
w17_second = w18_tables_init;
w17_aux_init = w18_aux_init;
w17_lookup = w19_ring_lookup;
w17_primary_init = w19_id_ring_init;
w17_rx_init = w19_rx_setup_9fc8;
w17_diag = 0x840048f4;
w17_rejoin = 0x8400e37a;
w18_diag_l2 = 0x840048f4;
w18_clear = w19_memfill;
w18_table_pre = w19_b928;
w18_table_post = w19_baae;
w18_table_mode = 0x8400a364;
w18_lookup_id = 0x84005200;
w18_register_irq = 0x84003254;
w20_selected_get = 0x84005200;
w20_log = 0x840048f4;
w20_ring_base = 0x3e9030fc;
w20_base_message = 0x8401c688;
w20_slot_base = 0x3e901f3c;
SECTIONS {
    .checked_base 0x8400b928 : { KEEP(*(.checked_base)) }
    .checked_slots 0x8400baae : { KEEP(*(.checked_slots)) }
    .cold_prefix 0x84055600 : { KEEP(*(.cold_prefix.entry)) *(.cold_prefix.text) }
    .cold_leaf 0x84055800 : {
        *l2_init.o(.text .text.* .rodata .rodata.*)
        *tables_init.o(.text .text.* .rodata .rodata.*)
        *aux_init.o(.text .text.* .rodata .rodata.*)
    }
    .rx_startup 0x84055b00 : { *(.text .text.*) *(.rodata .rodata.*) }
}
ASSERT(SIZEOF(.cold_prefix) == 194, "parent prefix moved")
ASSERT(SIZEOF(.cold_leaf) == 536, "parent leaves moved")
ASSERT(SIZEOF(.checked_base) == 38 && SIZEOF(.checked_slots) == 40, "checked-call intervals changed")
ASSERT(SIZEOF(.rx_startup) > 0 && ADDR(.rx_startup) + SIZEOF(.rx_startup) <= 0x84056000, "RX startup outside checked window")
