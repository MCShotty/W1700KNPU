/* Original software VMAs. No native implementation or string bytes are linked. */
OUTPUT_FORMAT("elf32-littleriscv")
OUTPUT_ARCH(riscv)
ENTRY(__reference_no_entry)

__reference_no_entry = 0;
__native_band0        = 0x8400dcc0;
__native_txcheck_diag = 0x840048f4;
__native_txcheck      = 0x8400e30e;
__native_pkt          = 0x8400dbbe;
__native_txpkt        = 0x8400e2bc;
__native_ba           = 0x8400dc0e;
__native_force        = 0x8400dace;

/* Derived from the AUIPC PCs and signed immediates in the original listing. */
__txcheck_name        = 0x8401d0b4; /* 0x8400fb8e + 0xd000 + 0x526 */
__txcheck_format      = 0x8401d244; /* 0x8400fb96 + 0xd000 + 0x6ae */

/* Separate ranges: no load segment contains any intervening gap bytes. */
PHDRS
{
    txpkt   PT_LOAD FLAGS(5);
    txcheck PT_LOAD FLAGS(5);
    ba      PT_LOAD FLAGS(5);
    pkt     PT_LOAD FLAGS(5);
    force   PT_LOAD FLAGS(5);
    band0   PT_LOAD FLAGS(5);
}

SECTIONS
{
    .ref.txpkt   0x8400fb2e : { KEEP(*(.ref.txpkt)) }   :txpkt
    .ref.txcheck 0x8400fb84 : { KEEP(*(.ref.txcheck)) } :txcheck
    .ref.ba      0x8400feac : { KEEP(*(.ref.ba)) }      :ba
    .ref.pkt     0x8400febe : { KEEP(*(.ref.pkt)) }     :pkt
    .ref.force   0x8400ff0c : { KEEP(*(.ref.force)) }   :force
    .ref.band0   0x8400ff88 : { KEEP(*(.ref.band0)) }   :band0

    .riscv.attributes 0 : { *(.riscv.attributes) } :NONE
    /DISCARD/ : { *(.text .data .bss .note.GNU-stack) }
}

ASSERT(SIZEOF(.ref.txpkt)   == 18, "txpkt span must be 18 bytes")
ASSERT(SIZEOF(.ref.txcheck) == 48, "txcheck span must be 48 bytes")
ASSERT(SIZEOF(.ref.ba)      == 18, "ba span must be 18 bytes")
ASSERT(SIZEOF(.ref.pkt)     == 18, "pkt span must be 18 bytes")
ASSERT(SIZEOF(.ref.force)   == 20, "force span must be 20 bytes")
ASSERT(SIZEOF(.ref.band0)   == 20, "band0 span must be 20 bytes")
