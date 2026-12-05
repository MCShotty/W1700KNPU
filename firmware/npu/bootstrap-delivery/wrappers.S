/* Six public wrappers; the reference variant emits the original code, not a post-link patch. */
.option push
.option rvc
.option norelax
.macro direct rd, target
    .option push
    .option norvc
    jal \rd, \target
    .option pop
.endm
.macro callback name, width, impl
    .section .cb_\name,"ax",@progbits
    .globl w29_\name
    .type w29_\name,@function
w29_\name:
#ifdef W29_REFERENCE
    .ifc \width,word
        c.lw a0, 8(a0)
        c.addi sp, -16
    .else
        lbu a0, 8(a0)
    .endif
#else
    direct zero, w29_\name\()_route
#endif
    .ifc \width,byte
        c.addi sp, -16
    .endif
    c.swsp ra, 12(sp)
    direct ra, \impl
    c.lwsp ra, 12(sp)
    c.li a0, 1
    c.addi sp, 16
    c.jr ra
    .size w29_\name, .-w29_\name
.endm
callback band0, byte, w29_impl_band0
callback pkt, word, w29_impl_pkt
callback txpkt, word, w29_impl_txpkt
callback ba, word, w29_impl_ba
callback force, byte, w29_impl_force

.section .cb_txcheck,"ax",@progbits
.globl w29_txcheck
.type w29_txcheck,@function
w29_txcheck:
    c.addi sp, -16
    c.swsp s0, 8(sp)
    addi a2, zero, 190
    c.mv s0, a0
    auipc a1, 0xd
    addi a1, a1, 0x526
    auipc a0, 0xd
    addi a0, a0, 0x6ae
    c.swsp ra, 12(sp)
    direct ra, w29_diagnostic
#ifdef W29_REFERENCE
    c.lw a0, 8(s0)
    direct ra, w29_impl_txcheck
#else
    c.mv a0, s0
    direct ra, w29_txcheck_route
#endif
    c.lwsp ra, 12(sp)
    c.lwsp s0, 8(sp)
    c.li a0, 1
    c.addi sp, 16
    c.jr ra
.size w29_txcheck, .-w29_txcheck
.option pop
