# W35: Wave 0 Reconciliation & Wave 1 Source-Reconstructed RV32 Hardware Primitives

- **Date:** 2026-12-07
- **Status:** Experimental offline successor to W34 (`production_selected: false`, `physical: false`). Shipping TX7 (`fcc181b2`) is unchanged.
- **Parent W34 CODE SHA-256:** `09bd03f3f70f67bd9c692258d13beef861cd80621cebb36b4913261bbc96bdfb`
- **Candidate W35 CODE SHA-256:** `020b5dde3afc530205cd7a92e8227a0df992526b95dfb88298dd5ed2b5840bf1` (`983` changed bytes vs W34)
- **Island reservation:** `0x84069000..0x8406b000` (`.w36_text` occupies `986` bytes).

## Wave 0 Reconciliation & Wave 1 Reconstruction

- **Wave 0 Reconciled:** Direct build-chain and binary verification confirms linear W34 (`09bd03f3…`) already embeds all 5 `W12–W16` RX workers (`rx-ring` @ `0x8405403c`, `rx-staging` @ `0x84054200`, `rx-reader` @ `0x84054400`, `rx-consumer` @ `0x84054b00`, `rx-primary` @ `0x84055200`) alongside `W17–W34` (`31 / 424` named functions = `8,458 B` / `7.89%`).
- **Wave 1 (`W35` `firmware/npu/hw-primitives/`):** Adds **12** freestanding C11 functions (`1,086 B` original `.text` -> **43 / 424** named functions = `9,544 B` / **8.90%** in one unified linear RV32 image):
  - Core/CSR helpers: `0x84004212` (`w36_read_mhartid`), `0x84004218` (`w36_hart_ascii_char`), `0x8400678e` (`w36_core_slot_word2`).
  - NPU HW spinlock unit (`0x1ec03000..0x1ec033ff`): `0x840064b4`, `0x8400651c`, `0x8400655c`, `0x8400666a`, `0x840066b6`, `0x840067b8`, `0x84006854`.
  - Host WLAN ring base wait & `0x40000000` DMA alias setup: `0x8400f832` (`w36_host_ring_bases_wait_f832`).
  - Host↔NPU mailbox bitmap diagnostic command (`0x3e902ac0`): `0x8400deb0` (`w36_mbox_bit_cmd_deb0`).

## Offline Verification Summary

- **Checked Linux C Loader (`PAIR.json`):** Compiled from patched Linux `6.18.66` `airoha_npu.c` with ASAN+UBSAN; accepted nominal + repeat, refused all malformed/mixed pairings (`-22`, zero side effects), refused shipping lock selection, and rejected all `17` structural bit-flip controls.
- **Unicorn RV32 Differential & Cross-Layer Callers (`CASES.json`):** `28` core/CSR traces, `1512` hardware spinlock traces, `2` host ring waiter traces, `9` mailbox bitmap cases, plus live `W27+W34` secondary ring FIFO and Wave 0 `W13 rx-staging` (`0x8400ac30`) executing through W35's C `0x840064b4`/`0x8400651c` spinlocks matched W34 bit-for-bit.

## Honest Boundary

Offline compilation, checked C loader harness, and Unicorn RV32 emulation only (`physical: false`, `production_selected: false`).
