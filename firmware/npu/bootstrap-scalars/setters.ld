OUTPUT_ARCH(riscv)
ENTRY(w30_force)
w30_force_value = 0x3e902a78;
w30_diag = 0x840048f4;
w30_band_resume = 0x8400dcc6; w30_store_resume = 0x8400dad8;
w30_first_resume = 0x8400dae4; w30_second_resume = 0x8400db0e; w30_third_resume = 0x8400db12;
SECTIONS {
    .sc_force 0x8400dace : { KEEP(*(.sc_force)) }
    .sc_band0 0x8400dcc0 : { KEEP(*(.sc_band0)) }
    .sc_routes 0x8405c800 : { KEEP(*(.sc_routes)) }
    .sc_text ALIGN(4) : { *(.text .text.*) }
}
ASSERT(SIZEOF(.sc_force)==100 && SIZEOF(.sc_band0)==26, "incorrect fixed scalar extent")
ASSERT(ADDR(.sc_text)+SIZEOF(.sc_text)<=0x8405d000, "scalar code exceeds reservation")
