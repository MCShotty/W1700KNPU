.option push
.option norvc
.option norelax
.section .rs_routes,"ax",@progbits

/* Preserve caller-saved registers across freestanding C resource stores. */
.globl w32_txcheck_route
.type w32_txcheck_route,@function
w32_txcheck_route:
    addi sp,sp,-16
    sw ra,12(sp)
    sw a0,8(sp)
    sw a1,4(sp)
    jal ra,w32_store_txcheck
    addi a5,a0,0
    lw a1,4(sp)
    lw a0,8(sp)
    lw ra,12(sp)
    addi sp,sp,16
    jal zero,w32_txcheck_resume
.size w32_txcheck_route,.-w32_txcheck_route

.macro store_s0_route name,callee,resume
    .globl w32_\name\()_route
    .type w32_\name\()_route,@function
w32_\name\()_route:
    addi sp,sp,-16
    sw ra,12(sp)
    sw a0,8(sp)
    sw a1,4(sp)
    addi a0,s0,0
    jal ra,\callee
    lw a1,4(sp)
    lw a0,8(sp)
    lw ra,12(sp)
    addi sp,sp,16
    jal zero,\resume
    .size w32_\name\()_route,.-w32_\name\()_route
.endm

store_s0_route pkt,w32_store_pkt,w32_pkt_resume
store_s0_route ba,w32_store_ba,w32_ba_resume
store_s0_route txpkt,w32_store_txpkt,w32_txpkt_resume
store_s0_route txpkt_oob,w32_store_txpkt,w32_txpkt_oob_resume
.option pop
