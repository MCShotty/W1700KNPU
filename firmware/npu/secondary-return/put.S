.option push
.option norvc
.option norelax
.section .put_hook,"ax",@progbits
.globl w27_hook
.type w27_hook,@function
w27_hook:
    j w27_select
.size w27_hook, .-w27_hook

.section .put_select,"ax",@progbits
.globl w27_select
.type w27_select,@function
w27_select:
    bnez a0, .Loriginal
    mv a0, s0
    jal ra, w27_put_owned
    mv a5, a0
    j w27_native_mask
.Loriginal:
    addi a5, gp, 0x7e0
    j w27_original_next
.size w27_select, .-w27_select
.option pop
