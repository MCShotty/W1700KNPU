.option push
.option norvc
.option norelax

.section .return_hook,"ax",@progbits
.globl w25_after_acquire
.type w25_after_acquire,@function
w25_after_acquire:
    j w25_select
.size w25_after_acquire, .-w25_after_acquire

.section .return_select,"ax",@progbits
.globl w25_select
.type w25_select,@function
w25_select:
    bne a0, zero, .Lnative
    mv a0, s0
    jal ra, w25_put_owned
    j w25_original_epilogue
.Lnative:
    /* Preserve the pre-existing route outside the source implementation's domain. */
    lhu a3, 0x7ec(gp)
    j w25_original_next
.size w25_select, .-w25_select
.option pop
