/* Only the W20 startup caller's dedicated ID-pop register changes. */
.option push
.option norvc
.option norelax
.section .pop_target,"ax",@progbits
.globl w22_startup_pop_target
.type w22_startup_pop_target,@function
w22_startup_pop_target:
    lui s9, %hi(w19_rx_id_pop_4c16)
.size w22_startup_pop_target, .-w22_startup_pop_target
.option pop
