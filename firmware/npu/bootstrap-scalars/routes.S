.option push
.option norvc
.option norelax
.section .sc_routes,"ax",@progbits

/* The audited scalar C instructions use only a0/a1. Preserve both and the original nested link. */
.macro route name,callee,destination
    .globl w30_\name\()_route
    .type w30_\name\()_route,@function
w30_\name\()_route:
    addi sp,sp,-16
    sw ra,12(sp)
    sw a0,8(sp)
    sw a1,4(sp)
    jal ra,\callee
    .ifnc \destination,none
        addi \destination,a0,0
    .endif
    lw a1,4(sp)
    lw a0,8(sp)
    lw ra,12(sp)
    addi sp,sp,16
    jal zero,w30_\name\()_resume
    .size w30_\name\()_route,.-w30_\name\()_route
.endm
route band,w30_band_line,a2
route store,w30_flag_store,none
route first,w30_flag_read,a5
route second,w30_flag_read,a5
route third,w30_flag_read,a5
.option pop
