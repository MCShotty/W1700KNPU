/* Sparse private comparison ELF; not a loader image. */
OUTPUT_ARCH(riscv)
ENTRY(audit_b928)
PHDRS { comparison PT_LOAD FLAGS(5); }
SECTIONS {
    .audit_b928 0x8400b928 : SUBALIGN(2) { KEEP(*(.text.audit_b928)) } :comparison
    .audit_baae 0x8400baae : SUBALIGN(2) { KEEP(*(.text.audit_baae)) } :comparison
    audit_getter_target = 0x84005200;
    audit_log_target = 0x840048f4;
    /DISCARD/ : { *(.comment) *(.note*) }
}
