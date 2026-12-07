/* Stationary original-form and candidate bootstrap resource setters (ops 7, 8, 23, 32). */
.option push
.option rvc
.option norelax
.macro far rd,target
    .option push
    .option norvc
    jal \rd,\target
    .option pop
.endm

.section .rs_pkt,"ax",@progbits
.globl w32_pkt
.type w32_pkt,@function
w32_pkt:
    c.addi sp,-16
    c.swsp s0,8(sp)
    c.swsp ra,12(sp)
    lui a5,0xc0000
    c.mv s0,a0
    bgeu a0,a5,.Lpkt_oob
.Lpkt_store:
    auipc a5,0xba8f6
#ifdef W32_REFERENCE
    sw s0,-0x262(a5)
#else
    far zero,w32_pkt_route
#endif
    c.mv a1,s0
    c.lwsp s0,8(sp)
    c.lwsp ra,12(sp)
    auipc a0,0xf
    addi a0,a0,-0x1a0
    c.addi sp,16
    far zero,w32_diag
.Lpkt_oob:
    auipc a0,0xf
    addi a0,a0,-0x6ae
    far ra,w32_diag
    c.mv a2,s0
    auipc a1,0xe
    addi a1,a1,0x500
    auipc a0,0xf
    addi a0,a0,-0x6a0
    far ra,w32_diag
    c.j .Lpkt_store
.size w32_pkt,.-w32_pkt

.section .rs_ba,"ax",@progbits
.globl w32_ba
.type w32_ba,@function
w32_ba:
    c.addi sp,-16
    c.swsp s0,8(sp)
    c.swsp ra,12(sp)
    lui a5,0xc0000
    c.mv s0,a0
    bgeu a0,a5,.Lba_oob
.Lba_store:
    auipc a5,0xba8f5
#ifdef W32_REFERENCE
    sw s0,0xc6(a5)
#else
    far zero,w32_ba_route
#endif
    c.mv a1,s0
    c.lwsp s0,8(sp)
    c.lwsp ra,12(sp)
    auipc a0,0xf
    addi a0,a0,-0x1dc
    c.addi sp,16
    far zero,w32_diag
.Lba_oob:
    auipc a0,0xf
    addi a0,a0,-0x6fe
    far ra,w32_diag
    c.mv a2,s0
    auipc a1,0xe
    addi a1,a1,0x4d8
    auipc a0,0xf
    addi a0,a0,-0x6f0
    far ra,w32_diag
    c.j .Lba_store
.size w32_ba,.-w32_ba

.section .rs_txpkt,"ax",@progbits
.globl w32_txpkt
.type w32_txpkt,@function
w32_txpkt:
    c.addi sp,-16
    c.swsp s0,8(sp)
    c.swsp ra,12(sp)
    lui a5,0xc0000
    c.mv s0,a0
    bgeu a0,a5,.Ltxpkt_oob
    auipc a5,0xba8f4
#ifdef W32_REFERENCE
    sw s0,0x7ec(a5)
#else
    far zero,w32_txpkt_route
#endif
    c.lwsp ra,12(sp)
    c.lwsp s0,8(sp)
    c.addi sp,16
    c.jr ra
.Ltxpkt_oob:
    auipc a0,0xe
    addi a0,a0,0x260
    far ra,w32_diag
    c.mv a2,s0
    auipc a1,0xe
    addi a1,a1,0x5a
    auipc a0,0xe
    addi a0,a0,0x26e
    far ra,w32_diag
    c.lwsp ra,12(sp)
    auipc a5,0xba8f4
#ifdef W32_REFERENCE
    sw s0,0x7b8(a5)
#else
    far zero,w32_txpkt_oob_route
#endif
    c.lwsp s0,8(sp)
    c.addi sp,16
    c.jr ra
.size w32_txpkt,.-w32_txpkt

.section .rs_txcheck,"ax",@progbits
.globl w32_txcheck
.type w32_txcheck,@function
w32_txcheck:
    lui a4,0x40000
    addi a5,a4,-1
    c.and a5,a0
    c.or a5,a4
    c.mv a1,a0
    auipc a4,0xba8f6
#ifdef W32_REFERENCE
    sw a5,0x380(a4)
#else
    far zero,w32_txcheck_route
#endif
    auipc a0,0xf
    addi a0,a0,-0x628
    far zero,w32_diag
.size w32_txcheck,.-w32_txcheck
.option pop
