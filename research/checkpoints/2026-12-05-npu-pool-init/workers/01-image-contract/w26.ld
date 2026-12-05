/* Strict section-image layout, not a program to launch. */
OUTPUT_ARCH(riscv)
ENTRY(w26_hook_boot_aux)

__w26_join_boot_aux     = 0x84004ede;
__w26_join_boot_regular = 0x84004f02;
__w26_join_boot_scratch = 0x84004f28;
__w26_join_reinit_aux   = 0x84004e4e;

/* One RX segment per executable section; no segment covers the native gaps. */
PHDRS {
    reinit_hook    PT_LOAD FLAGS(5);
    aux_hook       PT_LOAD FLAGS(5);
    regular_hook   PT_LOAD FLAGS(5);
    scratch_hook   PT_LOAD FLAGS(5);
    aux_adapter    PT_LOAD FLAGS(5);
    regular_adapter PT_LOAD FLAGS(5);
    scratch_adapter PT_LOAD FLAGS(5);
    reinit_adapter PT_LOAD FLAGS(5);
    index_body     PT_LOAD FLAGS(5);
    zero_body      PT_LOAD FLAGS(5);
}

SECTIONS {
    .w26.hook.reinit_aux   0x84004e42 : SUBALIGN(2) { KEEP(*(.w26.hook.reinit_aux)) } :reinit_hook
    .w26.hook.boot_aux     0x84004ed2 : SUBALIGN(2) { KEEP(*(.w26.hook.boot_aux)) } :aux_hook
    .w26.hook.boot_regular 0x84004ef6 : SUBALIGN(2) { KEEP(*(.w26.hook.boot_regular)) } :regular_hook
    .w26.hook.boot_scratch 0x84004f1e : SUBALIGN(2) { KEEP(*(.w26.hook.boot_scratch)) } :scratch_hook

    .w26.adapter.boot_aux     0x84059000 : { KEEP(*(.w26.adapter.boot_aux)) } :aux_adapter
    .w26.adapter.boot_regular 0x84059040 : { KEEP(*(.w26.adapter.boot_regular)) } :regular_adapter
    .w26.adapter.boot_scratch 0x84059080 : { KEEP(*(.w26.adapter.boot_scratch)) } :scratch_adapter
    .w26.adapter.reinit_aux   0x840590c0 : { KEEP(*(.w26.adapter.reinit_aux)) } :reinit_adapter
    .w26.loop.index           0x84059100 : { KEEP(*(.w26.loop.index)) } :index_body
    .w26.loop.zero            0x84059400 : { KEEP(*(.w26.loop.zero)) } :zero_body

    /DISCARD/ : { *(.text) *(.comment) *(.riscv.attributes) *(.note.GNU-stack) }

    ASSERT(SIZEOF(.w26.hook.reinit_aux) == 4 && SIZEOF(.w26.hook.boot_aux) == 4 &&
           SIZEOF(.w26.hook.boot_regular) == 4 && SIZEOF(.w26.hook.boot_scratch) == 4,
           "W26: each hook must be one 32-bit instruction")
    ASSERT(SIZEOF(.w26.adapter.boot_aux) == 32 && SIZEOF(.w26.adapter.boot_regular) == 32 &&
           SIZEOF(.w26.adapter.boot_scratch) == 32 && SIZEOF(.w26.adapter.reinit_aux) == 32,
           "W26: unexpected adapter width")
    ASSERT(SIZEOF(.w26.loop.index) > 0 && SIZEOF(.w26.loop.index) <= 0x300 &&
           SIZEOF(.w26.loop.zero) > 0 && SIZEOF(.w26.loop.zero) <= 0x400,
           "W26: unbounded C loop")
}
