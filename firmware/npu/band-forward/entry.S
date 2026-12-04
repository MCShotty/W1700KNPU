.option push
.option norvc
.option norelax
.section .forward_call,"ax",@progbits
.globl w23_forward_call
w23_forward_call:
    jal ra, w23_band_forward
.option pop
