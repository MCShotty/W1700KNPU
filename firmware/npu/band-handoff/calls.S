.option push
.option norvc
.option norelax
.section .band_batch_call,"ax",@progbits
.globl w23_batch_call
w23_batch_call:
    jal ra, w23_band_publish
.section .band_partial_call,"ax",@progbits
.globl w23_partial_call
w23_partial_call:
    jal ra, w23_band_publish
.option pop
