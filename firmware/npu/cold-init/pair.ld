OUTPUT_ARCH(riscv)
ENTRY(w17_enter)
w17_first = w18_l2_init;
w17_second = w18_tables_init;
w17_aux_init = w18_aux_init;
w17_lookup = 0x8400fab2;
w17_diag = 0x840048f4;
w17_primary_init = 0x8400a3bc;
w17_rx_init = 0x84009fc8;
w17_rejoin = 0x8400e37a;
w18_diag_l2 = 0x840048f4;
w18_clear = 0x840103aa;
w18_table_pre = 0x8400b928;
w18_table_mode = 0x8400a364;
w18_table_post = 0x8400baae;
w18_lookup_id = 0x84005200;
w18_register_irq = 0x84003254;
SECTIONS {
    .cold_prefix 0x84055600 : { KEEP(*(.cold_prefix.entry)) *(.cold_prefix.text) }
    .cold_leaf 0x84055800 : { *(.text .text.*) *(.rodata .rodata.*) }
}
ASSERT(SIZEOF(.cold_prefix) == 194, "parent wrapper size changed")
ASSERT(SIZEOF(.cold_leaf) > 0 && ADDR(.cold_leaf) + SIZEOF(.cold_leaf) <= 0x84056000, "leaf placement overflow")
