OUTPUT_ARCH(riscv)
ENTRY(reinit_reference)
w26_reinit_desc_a = 0x3e901ba8;
w26_reinit_desc_b = 0x3e901b9c;
w26_reinit_cursor = 0x3e901ba4;
w26_native_acquire = 0x840064b4;
w26_native_release = 0x8400651c;
PHDRS { reference PT_LOAD FLAGS(5); }
SECTIONS {
    .text.reinit_reference 0x84004e1c : { KEEP(*(.text.reinit_reference)) } :reference
}
ASSERT(reinit_reference == 0x84004e1c, "wrong public entry")
ASSERT(SIZEOF(.text.reinit_reference) == 0x5a, "wrong reinitializer extent")
