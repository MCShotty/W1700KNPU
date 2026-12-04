/* Offline candidate for the two original compressed instructions at 0x8400f5fe. */
.option norelax
.option rvc
.section .text
.globl w1700k_rx_publish_owner
.type w1700k_rx_publish_owner,@function
w1700k_rx_publish_owner:
    c.lwsp a5, 8(sp)
    fence iorw, iorw
    c.sw a5, 0(s0)
    fence iorw, iorw
    jal zero, w1700k_after_rx_owner
.size w1700k_rx_publish_owner, .-w1700k_rx_publish_owner
