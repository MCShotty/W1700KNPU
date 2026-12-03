/* Emulator-only reservation; not a production loader/memory contract. */
ENTRY(npu_emulation_txdone_callback)
original_desc_fe38 = 0x8400fe38;
original_bufid_4d96 = 0x84004d96;
original_skb_4a2c = 0x84004a2c;
original_skb_4a2e = 0x84004a2e;
original_skb_4a3e = 0x84004a3e;
original_skb_4b0c = 0x84004b0c;
original_skb_4b1a = 0x84004b1a;
original_txdone_b54a = 0x8400b54a;
original_lock_acquire = 0x840064b4;
original_lock_release = 0x8400651c;
w1700k_txdone_read_slot = 0x8400b0b0;
w1700k_txdone_enqueue = 0x8400ac30;
w1700k_txdone_rearm = 0x8400b1ee;
w1700k_rx_worker_exit = 0x8400a4fa;
w1700k_rx_original_drop = 0x8400a5ba;
SECTIONS {
    . = 0x84052000;
    .text : { *(.text*) }
    .rodata : { *(.rodata*) }
    .data : { *(.data*) }
    .bss : { *(.bss*) *(COMMON) }
    ASSERT(. <= 0x84052800, "TXDONE init overlaps return worker")
    .txdone_return_text 0x84052800 : { *(.txdone_return_text) }
    ASSERT(. <= 0x84053000, "TXDONE return code overlaps state")
    .txdone_return_state 0x84053000 (NOLOAD) : { *(.txdone_return_state) }
    ASSERT(. <= 0x84054000, "TXDONE return state overflow")
}
