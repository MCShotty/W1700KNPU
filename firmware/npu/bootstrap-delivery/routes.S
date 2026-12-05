.option push
.option norvc
.option norelax
.section .cb_routes,"ax",@progbits

/* The verified readers change only a0; preserve the link across the real C call. */
.macro route name, reader, target, keep_frame
    .globl w29_\name\()_route
    .type w29_\name\()_route,@function
w29_\name\()_route:
    addi sp, sp, -16
    sw ra, 12(sp)
    jal ra, \reader
    lw ra, 12(sp)
    .ifeq \keep_frame
        addi sp, sp, 16
    .endif
    jal zero, \target
    .size w29_\name\()_route, .-w29_\name\()_route
.endm
route band0, w29_read_byte, w29_join_band0, 0
route txcheck, w29_read_word, w29_impl_txcheck, 0
route pkt, w29_read_word, w29_join_pkt, 1
route txpkt, w29_read_word, w29_join_txpkt, 1
route ba, w29_read_word, w29_join_ba, 1
route force, w29_read_byte, w29_join_force, 0
.option pop
