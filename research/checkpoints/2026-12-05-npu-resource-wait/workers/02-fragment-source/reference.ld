OUTPUT_FORMAT("elf32-littleriscv")
OUTPUT_ARCH(riscv)
ENTRY(reference_first)

/* Two short LOAD extents, not one extent filled through the live gap. */
PHDRS
{
    first PT_LOAD FLAGS(5);
    retry PT_LOAD FLAGS(5);
}

SECTIONS
{
    .rw_first 0x84004f0a : { KEEP(*(.rw_first)) } :first
    .rw_retry 0x84004f16 : { KEEP(*(.rw_retry)) } :retry
    /DISCARD/ : { *(.text .data .bss .note.GNU-stack) }
}

ASSERT(ADDR(.rw_first) == 0x84004f0a && SIZEOF(.rw_first) == 4,
       "native first decision must occupy [0x84004f0a,0x84004f0e)")
ASSERT(ADDR(.rw_retry) == 0x84004f16 && SIZEOF(.rw_retry) == 4,
       "native retry decision must occupy [0x84004f16,0x84004f1a)")
ASSERT(ADDR(.rw_first) + SIZEOF(.rw_first) <= 0x84004f12 &&
       0x84004f12 + 4 == ADDR(.rw_retry), "native delay call/link must stay outside both fragments")
