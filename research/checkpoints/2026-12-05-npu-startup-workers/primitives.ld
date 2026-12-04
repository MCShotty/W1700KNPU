OUTPUT_ARCH(riscv)
ENTRY(w19_id_ring_init)
SECTIONS { .primitives 0x86000000 : { *(.text .text.*) } }
ASSERT(SIZEOF(.primitives) <= 4096, "unexpected isolated primitive size")
