.option push
.option norvc
.option norelax
.section .outer_entry,"ax",@progbits
.global w24_public_rx
.type w24_public_rx,@function
w24_public_rx:
    j w24_dispatch
.size w24_public_rx, .-w24_public_rx

.section .outer_dispatch,"ax",@progbits
.global w24_dispatch
.type w24_dispatch,@function
w24_dispatch:
    sltiu a4, a0, 2
    beq a4, zero, .Lnative
    j w24_rx_service
.Lnative:
    /* Replay the only displaced instruction. It defines a4 without reading it. */
    slli a4, a0, 2
    j w24_native_after_first
.size w24_dispatch, .-w24_dispatch
.option pop
