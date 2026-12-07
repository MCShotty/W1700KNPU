/* Stationary hooks and routes for W34 runtime RX ID pops (0x84004c16 and 0x84004d9a). */
.option push
.option norvc
.option norelax

.section .pop_pri_hook,"ax",@progbits
.globl w34_primary_hook
.type w34_primary_hook,@function
w34_primary_hook:
#ifdef W34_REFERENCE
    csrr a2,mhartid
#else
    jal zero,w34_primary_pop_c
#endif
.size w34_primary_hook,.-w34_primary_hook

.section .pop_sec_hook,"ax",@progbits
.globl w34_secondary_hook
.type w34_secondary_hook,@function
w34_secondary_hook:
#ifdef W34_REFERENCE
    addi a4,a3,1
#else
    jal zero,w34_secondary_route
#endif
.size w34_secondary_hook,.-w34_secondary_hook

#ifndef W34_REFERENCE
.section .pop_routes,"ax",@progbits
.globl w34_secondary_route
.type w34_secondary_route,@function
w34_secondary_route:
    /* Caller frame already saved ra @ 12(sp), s0 @ 8(sp) and acquired lock 0x3e901b9c. */
    addi a0,a3,0
    jal ra,w34_secondary_pop_c
    addi s0,a0,0
    lui a0,0x3e902
    addi a0,a0,-0x464
    jal zero,w34_secondary_unlock
.size w34_secondary_route,.-w34_secondary_route
#endif
.option pop
