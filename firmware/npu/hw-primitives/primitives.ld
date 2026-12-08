OUTPUT_ARCH(riscv)
ENTRY(w36_hook_4212)

w36_printf_48f4 = 0x840048f4;

SECTIONS {
    .w36_hook_4212 0x84004212 : { KEEP(*(.w36_hook_4212)) }
    .w36_hook_4218 0x84004218 : { KEEP(*(.w36_hook_4218)) }
    .w36_hook_64b4 0x840064b4 : { KEEP(*(.w36_hook_64b4)) }
    .w36_hook_651c 0x8400651c : { KEEP(*(.w36_hook_651c)) }
    .w36_hook_655c 0x8400655c : { KEEP(*(.w36_hook_655c)) }
    .w36_hook_666a 0x8400666a : { KEEP(*(.w36_hook_666a)) }
    .w36_hook_66b6 0x840066b6 : { KEEP(*(.w36_hook_66b6)) }
    .w36_hook_678e 0x8400678e : { KEEP(*(.w36_hook_678e)) }
    .w36_hook_67b8 0x840067b8 : { KEEP(*(.w36_hook_67b8)) }
    .w36_hook_6854 0x84006854 : { KEEP(*(.w36_hook_6854)) }
    .w36_hook_deb0 0x8400deb0 : { KEEP(*(.w36_hook_deb0)) }
    .w36_hook_f832 0x8400f832 : { KEEP(*(.w36_hook_f832)) }

    .w36_text 0x84069000 : {
        *(.text .text.*)
        *(.rodata .rodata.*)
    }
    /DISCARD/ : { *(.comment) *(.note*) }
}

ASSERT(SIZEOF(.w36_hook_4212) == 4 && SIZEOF(.w36_hook_4218) == 4 &&
       SIZEOF(.w36_hook_64b4) == 4 && SIZEOF(.w36_hook_651c) == 4 &&
       SIZEOF(.w36_hook_655c) == 4 && SIZEOF(.w36_hook_666a) == 4 &&
       SIZEOF(.w36_hook_66b6) == 4 && SIZEOF(.w36_hook_678e) == 4 &&
       SIZEOF(.w36_hook_67b8) == 4 && SIZEOF(.w36_hook_6854) == 4 &&
       SIZEOF(.w36_hook_deb0) == 4 && SIZEOF(.w36_hook_f832) == 4,
       "incorrect W36 hook extents")
ASSERT(ADDR(.w36_text) + SIZEOF(.w36_text) <= 0x8406b000,
       "W36 hardware primitives exceed 0x84069000..0x8406b000 island")
