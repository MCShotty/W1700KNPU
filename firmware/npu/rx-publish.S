/* Order descriptor metadata before ownership, and ownership before the ring index. */
.option norelax
.option rvc
.section .rx_publish,"ax",@progbits
.globl w1700k_rx_publish_owner
.type w1700k_rx_publish_owner,@function
w1700k_rx_publish_owner:
    c.lwsp a5, 8(sp)
    fence iorw, iorw
    c.sw a5, 0(s0)
    fence iorw, iorw
    .option norvc
    jal zero, w1700k_after_rx_owner
.size w1700k_rx_publish_owner, .-w1700k_rx_publish_owner
