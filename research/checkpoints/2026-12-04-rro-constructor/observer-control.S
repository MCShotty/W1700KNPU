/* A synthetic memory sequence, not a radio or NPU firmware image. */
    .option norvc
    .option norelax
    .text
    .global control
control:
    sw a1,0(a0)
    lw t0,0(a0)
    add t1,a1,a2
    li t2,8192
    beq a2,t2,signs
    mv t0,a1
clear:
    sw zero,0(t0)
    addi t0,t0,4
    bltu t0,t1,clear
signs:
    mv t0,a1
    li t2,255
mark:
    sb t2,7(t0)
    addi t0,t0,8
    bltu t0,t1,mark
    mv t0,a1
check:
    lbu t2,7(t0)
    addi t0,t0,8
    bltu t0,t1,check
    li t2,8192
    beq a2,t2,finish
    mv t0,a1
words:
    lw t2,0(t0)
    lw t2,4(t0)
    addi t0,t0,8
    bltu t0,t1,words
finish:
    lw t2,0(a0)
    ret
    .global reset_control
reset_control:
    lw t2,0(a0)
    add t1,a1,a2
    j signs
