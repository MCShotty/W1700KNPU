.section .stage_enter,"ax",@progbits
.globl w1700k_stage_enter
.type w1700k_stage_enter,@function
w1700k_stage_enter:
    addi sp, sp, -16
    sw ra, 12(sp)
    call rxs_consume
    lw ra, 12(sp)
    addi sp, sp, 16
    jal zero, rxs_worker_tail
.size w1700k_stage_enter, .-w1700k_stage_enter

.section .text.rxs_delay,"ax",@progbits
.globl rxs_delay
.type rxs_delay,@function
rxs_delay:
    addi sp, sp, -16
1:  addi a0, a0, -1
    sw a0, 12(sp)
    bnez a0, 1b
    addi sp, sp, 16
    ret
.size rxs_delay, .-rxs_delay
