OUTPUT_ARCH(riscv)
ENTRY(w29_txcheck)
w29_diagnostic = 0x840048f4;
w29_impl_band0 = 0x8400dcc0; w29_join_band0 = 0x8400ff8c;
w29_impl_txcheck = 0x8400e30e;
w29_impl_pkt = 0x8400dbbe; w29_join_pkt = 0x8400fec2;
w29_impl_txpkt = 0x8400e2bc; w29_join_txpkt = 0x8400fb32;
w29_impl_ba = 0x8400dc0e; w29_join_ba = 0x8400feb0;
w29_impl_force = 0x8400dace; w29_join_force = 0x8400ff10;
SECTIONS {
    .cb_txpkt 0x8400fb2e : { KEEP(*(.cb_txpkt)) }
    .cb_txcheck 0x8400fb84 : { KEEP(*(.cb_txcheck)) }
    .cb_ba 0x8400feac : { KEEP(*(.cb_ba)) }
    .cb_pkt 0x8400febe : { KEEP(*(.cb_pkt)) }
    .cb_force 0x8400ff0c : { KEEP(*(.cb_force)) }
    .cb_band0 0x8400ff88 : { KEEP(*(.cb_band0)) }
    .cb_routes 0x8405c000 : { KEEP(*(.cb_routes)) }
    .cb_text ALIGN(4) : { *(.text .text.*) }
}
ASSERT(SIZEOF(.cb_txcheck)==48 && SIZEOF(.cb_band0)==20 && SIZEOF(.cb_force)==20, "unexpected wrapper extent")
ASSERT(SIZEOF(.cb_pkt)==18 && SIZEOF(.cb_ba)==18 && SIZEOF(.cb_txpkt)==18, "unexpected word wrapper extent")
ASSERT(ADDR(.cb_text)+SIZEOF(.cb_text)<=0x8405c800, "callback service exceeds reservation")
