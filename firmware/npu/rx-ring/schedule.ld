ENTRY(w1700k_rx_ring_publish)
w1700k_rx_write_slot = 0x8400f528;
w1700k_rx_diagnostic = 0x840048f4;
w1700k_rx_invalid_group = 0x8401cf04;
SECTIONS {
    .rx_ring 0x8405403c : { KEEP(*(.rx_ring)) }
    ASSERT(SIZEOF(.rx_ring) > 0 && SIZEOF(.rx_ring) <= 0x200, "RX ring code exceeds its reservation")
}
