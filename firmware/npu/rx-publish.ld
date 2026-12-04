ENTRY(w1700k_rx_publish_owner)
w1700k_after_rx_owner = 0x8400f602;
SECTIONS {
    .rx_publish 0x8405402c : { KEEP(*(.rx_publish)) }
    ASSERT(SIZEOF(.rx_publish) == 16, "unexpected RX publication extent")
}
