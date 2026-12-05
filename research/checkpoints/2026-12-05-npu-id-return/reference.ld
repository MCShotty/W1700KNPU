OUTPUT_ARCH(riscv)
ENTRY(put_reference)
w25_native_acquire = 0x840064b4;
w25_native_release = 0x8400651c;
w25_id_lock = 0x3e901bc4;
w25_id_total = 0x3e901bb0;
w25_id_stats_ptr = 0x3e901f08;
SECTIONS {
    .text.put_reference 0x84004b96 : { KEEP(*(.text.put_reference)) }
}
ASSERT(put_reference == 0x84004b96, "wrong original VMA")
ASSERT(SIZEOF(.text.put_reference) == 128, "ordinary public put has 128 bytes")
