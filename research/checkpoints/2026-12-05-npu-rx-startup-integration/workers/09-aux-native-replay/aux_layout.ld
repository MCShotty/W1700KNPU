/* Standalone fixture only; this VMA is not a firmware placement. */
OUTPUT_ARCH(riscv)
ENTRY(w19_aux_service_8f6e)
SECTIONS {
  . = 0x86000000;
  .text : { *(.text .text.*) }
}
