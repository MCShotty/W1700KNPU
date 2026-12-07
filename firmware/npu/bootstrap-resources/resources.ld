OUTPUT_ARCH(riscv)
ENTRY(w32_txcheck)
w32_txcheck_cell = 0x3e90469c;
w32_pkt_cell     = 0x3e90396c;
w32_txpkt_cell   = 0x3e902ab8;
w32_ba_cell      = 0x3e902ce4;
w32_diag         = 0x840048f4;
w32_pkt_resume       = 0x8400dbd6;
w32_ba_resume        = 0x8400dc26;
w32_txpkt_resume     = 0x8400e2d4;
w32_txpkt_oob_resume = 0x8400e308;
w32_txcheck_resume   = 0x8400e324;
SECTIONS {
    .rs_pkt     0x8400dbbe : { KEEP(*(.rs_pkt)) }
    .rs_ba      0x8400dc0e : { KEEP(*(.rs_ba)) }
    .rs_txpkt   0x8400e2bc : { KEEP(*(.rs_txpkt)) }
    .rs_txcheck 0x8400e30e : { KEEP(*(.rs_txcheck)) }
    .rs_routes  0x8405d800 : { KEEP(*(.rs_routes)) }
    .rs_text    ALIGN(4)   : { *(.text .text.*) }
}
ASSERT(SIZEOF(.rs_pkt)==80 && SIZEOF(.rs_ba)==80 && SIZEOF(.rs_txpkt)==82 && SIZEOF(.rs_txcheck)==34,
       "incorrect fixed resource setter extents")
ASSERT(ADDR(.rs_text)+SIZEOF(.rs_text)<=0x8405e000, "resource setters exceed reservation")
