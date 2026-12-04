OUTPUT_ARCH(riscv)
ENTRY(w17_enter)

w17_first        = 0x8400d1a0;
w17_second       = 0x8400d1d4;
w17_lookup       = 0x8400fab2;
w17_diag         = 0x840048f4;
w17_primary_init = 0x8400a3bc;
w17_aux_init     = 0x8400981c;
w17_rx_init      = 0x84009fc8;
w17_rejoin       = 0x8400e37a;

/* Provisional VMA. A link alone cannot authorize placement in a parent. */
SECTIONS
{
    .cold_prefix 0x84055600 : {
        KEEP(*(.cold_prefix.entry))
        *(.cold_prefix.text)
        *(.text .text.*)
    }
}
ASSERT(w17_enter == ADDR(.cold_prefix), "misplaced w17_enter")
ASSERT(SIZEOF(.cold_prefix) > 0 && ADDR(.cold_prefix) + SIZEOF(.cold_prefix) <= 0x84056000,
       "cold prefix exceeds proposed window")
