/* A comparison ELF, not a load image. No external ROM data is included. */
OUTPUT_FORMAT("elf32-littleriscv")
OUTPUT_ARCH(riscv)
ENTRY(w30_force)

__w30_stock_log = 0x840048f4;

PHDRS
{
    stock_force PT_LOAD FLAGS(5);
    stock_band0 PT_LOAD FLAGS(5);
}

SECTIONS
{
    .sc_force 0x8400dace : { KEEP(*(.sc_force)) } :stock_force
    .sc_band0 0x8400dcc0 : { KEEP(*(.sc_band0)) } :stock_band0

    ASSERT(ADDR(.sc_force) == 0x8400dace && SIZEOF(.sc_force) == 100 &&
           w30_force == ADDR(.sc_force), "wrong stock force start or extent")
    ASSERT(ADDR(.sc_band0) == 0x8400dcc0 && SIZEOF(.sc_band0) == 26 &&
           w30_band0 == ADDR(.sc_band0), "wrong stock band0 start or extent")
}
