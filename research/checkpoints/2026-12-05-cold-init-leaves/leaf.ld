OUTPUT_ARCH(riscv)
ENTRY(w18_l2_init)
w18_diag_l2 = 0x840048f4;
w18_clear = 0x840103aa;
w18_table_pre = 0x8400b928;
w18_table_mode = 0x8400a364;
w18_table_post = 0x8400baae;
w18_lookup_id = 0x84005200;
w18_register_irq = 0x84003254;
SECTIONS {
    .leaf_test 0x85000000 : { *(.text .text.*) }
}
ASSERT(SIZEOF(.leaf_test) > 0 && SIZEOF(.leaf_test) <= 0x2000, "unexpected isolated leaf size")
