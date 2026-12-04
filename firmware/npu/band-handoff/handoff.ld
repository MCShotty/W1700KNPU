OUTPUT_ARCH(riscv)
ENTRY(w23_band_publish)
SECTIONS {
    .band_batch_call 0x84009f58 : { KEEP(*(.band_batch_call)) }
    .band_partial_call 0x84009f9e : { KEEP(*(.band_partial_call)) }
    .band_record 0x8400f386 : { KEEP(*(.band_record)) }
    .band_special 0x8400f508 : { KEEP(*(.band_special)) }
    .band_publish 0x84057200 : { *(.text .text.*) }
}
ASSERT(SIZEOF(.band_batch_call) == 4 && SIZEOF(.band_partial_call) == 4, "JAL or true return moved")
ASSERT(SIZEOF(.band_record) == 0x5e && w23_record_tail == 0x8400f3c8, "packed-record extent changed")
ASSERT(SIZEOF(.band_special) == 8, "all-ones-field branch changed")
ASSERT(w23_band_publish == ADDR(.band_publish) && SIZEOF(.band_publish) <= 0x200, "publisher escaped reservation")
