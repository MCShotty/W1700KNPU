# Factory image analysis provenance

Analyzed the AArch64 Linux 5.4.55 objects from the checksum-verified Gemtek root filesystem with Ghidra 12.2, JDK 25 and the ELF loader. The portable [factory replay](../../../tests/npu/tx8/triband/factory.py) verifies input hashes and uses the ELF symbols and relocations directly. Its addresses are section offsets. The table below uses Ghidra program addresses from this import.

| Module | Function or entry | Address |
| --- | --- | --- |
| mt7990 | primary option table writer | 0x00101234 |
| mt7991 | secondary option table writer | 0x00100034 |
| mtk_hwifi | mtk_bus_get_txq | 0x00101520 |
| mtk_hwifi | mtk_ge_tx_data | 0x0010cc30 |
| mtk_pci | PCI queue lookup, pci_dma_ops + 0x88 | 0x00100864 |
| mtk_pci | npu_allowed_ring | 0x00104ea0 |
| mtk_pci | npu_get_pcie_index | 0x00104f50 |
| mtk_pci | npu_band_trans_bit2num | 0x00105080 |
| mtk_pci | npu_pci_dma_init_tx_data_queue | 0x00105830 |
| mtk_pci | npu_hw_init_queue_bus_write | 0x00106600 |
| mtk_pci | npu_pci_dma_tx_data_queue | 0x00107124 |
| hostadpt | hostadpt_tx_handler | 0x00101944 |
| hw_nat | PpeWifiFastTxHandler | 0x0011bd30 |
| mt_wifi | set_hnat_register | 0x00230300 |
| npu | npu_wifi_offload_get_dbg_counter_address | 0x00100b50 |

All 15 selected decompilations completed. The large mt_wifi import hit the initial 180-second analysis limit and was repeated with a 900-second limit. Ghidra reported two VarnodeContext errors at 0x00283f40 and 0x00283f8c in that module. The band selection evidence uses the separately executed MT7990, MT7991, PCI and hwifi code. Neither of the failed analysis sites supplies a routing decision.

The archive's NPU CODE is 88,900 bytes, SHA-256 `41a305afcab044a6ee590f1f3cedf75c1af854e76d89a538dfa8bb64922e69ba`. DATA is 2,724 bytes, SHA-256 `3d2b1349dab76300f6b1ed4540608ee4df4dffc0806fdeb7af2ea68834223002`. The TX8 builds use the repository's OpenWrt MT7996 inputs. No factory binary was transplanted. The experiment establishes host-side behavior from the factory objects and worker behavior from the selected TX8 images. The full factory runtime, internal radio scheduling, physical RF performance and actual PPE installation remain unmeasured.
