/* ABI-only test caller: take the selected kernel mutex, call reset, and return its result. */
.text
.align 2
.global w1700k_locked_reset
.type w1700k_locked_reset, %function
w1700k_locked_reset:
    stp x29, x30, [sp, #-64]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x23, x4
    mov w24, w5
    mov x0, x21
    blr x22
    mov x0, x19
    mov w1, w24
    blr x20
    mov w19, w0
    mov x0, x21
    blr x23
    mov w0, w19
    ldp x23, x24, [sp, #48]
    ldp x21, x22, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #64
    ret
.size w1700k_locked_reset, .-w1700k_locked_reset
