/* Exact VMA and span, not a memory map or a firmware image layout. */
OUTPUT_FORMAT("elf32-littleriscv")
OUTPUT_ARCH(riscv)
ENTRY(boot_reference)

w26_native_getter = 0x84005200;
w26_native_delay  = 0x8400420a;

SECTIONS {
    .text.boot_reference 0x84004e76 : { KEEP(*(.text.boot_reference)) }
}

ASSERT(ADDR(.text.boot_reference) == 0x84004e76, "boot section must be stationary")
ASSERT(boot_reference == 0x84004e76, "unexpected padding before boot entry")
ASSERT(w26_boot_getter_anchor == w26_native_getter, "compressed getter anchor moved")
ASSERT(boot_reference_ret == 0x84004f48, "wrong RET PC")
ASSERT(boot_reference_end == 0x84004f4a, "wrong exclusive end")
ASSERT(SIZEOF(.text.boot_reference) == 0xd4, "wrong boot section size")
