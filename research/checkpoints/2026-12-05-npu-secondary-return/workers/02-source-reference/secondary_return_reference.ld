OUTPUT_ARCH(riscv)
ENTRY(secondary_return_reference)
w27_descriptor     = 0x3e901ba8;
w27_stats_pointer  = 0x3e901f08;
w27_native_acquire = 0x840064b4;
w27_native_release = 0x8400651c;
PHDRS { reference PT_LOAD FLAGS(5); }
SECTIONS {
    .text.secondary_return_reference 0x84004d0e : {
        KEEP(*(.text.secondary_return_reference))
    } :reference
}
ASSERT(secondary_return_reference == 0x84004d0e, "wrong public entry")
ASSERT(SIZEOF(.text.secondary_return_reference) == 0x72, "wrong secondary return extent")
