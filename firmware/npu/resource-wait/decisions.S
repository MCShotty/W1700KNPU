.option push
.option rvc
.option norelax
.macro route
    .option push
    .option norvc
    jal zero,w31_wait_route
    .option pop
.endm
.section .rw_first,"ax",@progbits
.globl w31_first
.type w31_first,@function
w31_first:
#ifdef W31_REFERENCE
    .set .Lspan,w31_first+16
    c.lw a5,0(s0)
    c.bnez a5,.Lspan
#else
    route
#endif
.size w31_first,.-w31_first
.section .rw_retry,"ax",@progbits
.globl w31_retry
.type w31_retry,@function
w31_retry:
#ifdef W31_REFERENCE
    .set .Lwait,w31_retry-8
    c.lw a5,0(s0)
    c.beqz a5,.Lwait
#else
    route
#endif
.size w31_retry,.-w31_retry
.option pop
