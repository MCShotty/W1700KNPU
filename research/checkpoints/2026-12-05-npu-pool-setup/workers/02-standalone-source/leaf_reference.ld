OUTPUT_FORMAT("elf32-littleriscv")
OUTPUT_ARCH(riscv)
ENTRY(leaf_reference)

/* Absolute relocation targets, not sections or allocated memory. */
leaf_desc_28 = 0x3e901b9c;
leaf_desc_29 = 0x3e901ba8;
leaf_desc_19 = 0x3e901bb8;
leaf_desc_20 = 0x3e901bc4;

PHDRS { leaf PT_LOAD FLAGS(5); }
SECTIONS
{
    .text.leaf_reference 0x84004ccc : {
        KEEP(*(.text.leaf_reference))
    } :leaf
    .riscv.attributes 0 : { *(.riscv.attributes) } :NONE
    /DISCARD/ : { *(.text .data .bss .comment .note.GNU-stack) }
}
ASSERT(leaf_reference == 0x84004ccc, "standalone entry moved")
ASSERT(LOADADDR(.text.leaf_reference) == 0x84004ccc, "standalone load address moved")
ASSERT(SIZEOF(.text.leaf_reference) == 0x42, "standalone leaf must be 66 bytes")
