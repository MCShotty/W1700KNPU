.option push
.option norvc
.option norelax
.section .rw_route,"ax",@progbits
.globl w31_wait_route
.type w31_wait_route,@function
w31_wait_route:
    addi sp,sp,-16
    sw ra,12(sp)
    sw a0,8(sp)
    jal ra,w31_read_resident
    addi a5,a0,0
    lw a0,8(sp)
    lw ra,12(sp)
    addi sp,sp,16
    beq a5,zero,.Lwait
    jal zero,w31_span
.Lwait:
    jal zero,w31_wait
.size w31_wait_route,.-w31_wait_route
.option pop
