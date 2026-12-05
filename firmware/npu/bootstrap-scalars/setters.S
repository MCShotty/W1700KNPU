/* The original-form and candidate keep every diagnostic and conditional at its original PC. */
.option push
.option rvc
.option norelax
.macro far rd,target
    .option push
    .option norvc
    jal \rd,\target
    .option pop
.endm
.section .sc_band0,"ax",@progbits
.globl w30_band0
.type w30_band0,@function
w30_band0:
    c.lui a2,2
#ifdef W30_REFERENCE
    addi a2,a2,0x32b
#else
    far zero,w30_band_route
#endif
    auipc a1,0xe
    addi a1,a1,0x492
    auipc a0,0xf
    addi a0,a0,-0x246
    far zero,w30_diag
.size w30_band0,.-w30_band0

.section .sc_force,"ax",@progbits
.globl w30_force
.type w30_force,@function
w30_force:
    c.addi sp,-16
    auipc a5,0xba8f5
#ifdef W30_REFERENCE
    sb a0,-0x58(a5)
#else
    far zero,w30_store_route
#endif
    c.swsp s0,8(sp)
    c.swsp ra,12(sp)
    auipc a5,0xba8f5
#ifdef W30_REFERENCE
    lbu a5,-0x64(a5)
#else
    far zero,w30_first_route
#endif
    auipc s0,0xba8f5
    addi s0,s0,-0x6c
    auipc a1,0xf
    addi a1,a1,-0x138
    c.beqz a5,.Lnotice
    auipc a1,0xf
    addi a1,a1,-0x14a
.Lnotice:
    auipc a0,0xf
    addi a0,a0,-0x142
    far ra,w30_diag
#ifdef W30_REFERENCE
    lbu a5,0(s0)
    lbu a5,0(s0)
#else
    far zero,w30_second_route
    far zero,w30_third_route
#endif
    c.li a4,1
    bltu a4,a5,.Lother
    c.lwsp ra,12(sp)
    c.lwsp s0,8(sp)
    c.addi sp,16
    c.jr ra
.Lother:
    c.lwsp s0,8(sp)
    c.lwsp ra,12(sp)
    auipc a0,0xf
    addi a0,a0,-0x154
    c.addi sp,16
    far zero,w30_diag
.size w30_force,.-w30_force
.option pop
