/* Layout of a standalone proposal ELF, not a firmware link or patch script. */
OUTPUT_ARCH(riscv)
ENTRY(w26_site_secondary)

w26_resume_reinit    = 0x84004e4e;
w26_resume_secondary = 0x84004ede;
w26_resume_regular   = 0x84004f02;
w26_resume_scratch   = 0x84004f28;

SECTIONS
{
    .w26.hook.reinit 0x84004e42 : SUBALIGN(2) { KEEP(*(.w26.hook.reinit)) }
    .w26.hook.secondary 0x84004ed2 : SUBALIGN(2) { KEEP(*(.w26.hook.secondary)) }
    .w26.hook.regular 0x84004ef6 : SUBALIGN(2) { KEEP(*(.w26.hook.regular)) }
    .w26.hook.scratch 0x84004f1e : SUBALIGN(2) { KEEP(*(.w26.hook.scratch)) }
    .w26.body 0x84059000 : { KEEP(*(.w26.adapters)) KEEP(*(.w26.loops)) }
    .unexpected : {
        *(.text .text.* .rodata .rodata.* .data .data.* .sdata .sdata.*)
        *(.bss .bss.* .sbss .sbss.* .got .got.* .eh_frame .eh_frame.*)
    }
    ASSERT(w26_site_reinit == 0x84004e42 && SIZEOF(.w26.hook.reinit) == 4,
           "reinit hook must be one 4-byte instruction")
    ASSERT(w26_site_secondary == 0x84004ed2 && SIZEOF(.w26.hook.secondary) == 4,
           "boot secondary hook must be one 4-byte instruction")
    ASSERT(w26_site_regular == 0x84004ef6 && SIZEOF(.w26.hook.regular) == 4,
           "boot regular hook must be one 4-byte instruction")
    ASSERT(w26_site_scratch == 0x84004f1e && SIZEOF(.w26.hook.scratch) == 4,
           "boot scratch hook must be one 4-byte instruction")
    ASSERT(ADDR(.w26.body) == 0x84059000 && SIZEOF(.w26.body) <= 0x800,
           "adapters and C loops must fit the W26 window")
    ASSERT(SIZEOF(.unexpected) == 0, "unexpected code or data outside the W26 sections")
}
