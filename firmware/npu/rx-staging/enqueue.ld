ENTRY(w1700k_rx_enqueue)
w1700k_fifo_acquire = 0x840064b4;
w1700k_fifo_release = 0x8400651c;
SECTIONS {
    .rx_enqueue 0x84054200 : { KEEP(*(.rx_enqueue)) }
    ASSERT(SIZEOF(.rx_enqueue) > 0 && SIZEOF(.rx_enqueue) <= 0x400, "RX ingress exceeds reservation")
}
