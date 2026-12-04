# Host RX IRQ: producer-to-latch evidence

**Finding:** No independently evidenced source sets bit 16 or bit 17 of `0x1ec0d030` in the scoped inputs. This leaves the hardware mapping unknown; it does not rule out a peripheral side effect or a software path outside the census.

## Run offline

From the proposal directory, with Python 3 and the scoped checkout:

```sh
python3 -B rx_irq_evidence.py --root /path/to/checkout
python3 -B -m unittest -v test_rx_irq_evidence
```

The classifier parses s1 and s4 and resolves fixed RV32 sites from literal s8 excerpts. Optional `--native /path/to/s8-listing.txt` substitutes the local listing, with or without evidence line prefixes. s2, s6 and s7 are reported/source evidence, not additional raw traces. The CLI only reads regular text files and prints JSON. It does not run the checkpoint scripts, replay MMIO, or authenticate the receipts. The regressions use projections of existing receipt rows and offline negative controls; no hardware-positive fixture. Tests not run here.

## Evidence map

| Boundary | What the evidence supports |
|---|---|
| Radio setup | s6:153–177 sends `SET_WAIT_PCIE_ADDR` index 8 (`MT_RXQ_RRO_IND_RING_BASE`) and `SET_WAIT_TX_RING_PCIE_ADDR` index 3 (`MT_RRO_ACK_SN_CTRL`). s1:26–86 records the corresponding setup-cell values: `0x3e902a9c → 0x2000a040`, `0x3e904610 → 0x2000a050`. The setter PCs there are derived, not separate traced stores (`setter_trace: null`). |
| Radio retirement | In both s1 isolated decoder trials, `0x8400c494` loads the bound ACK pointer and `0x8400c4a0` writes `0x04150400` to `0x2000a050`. At `0x8400c4de/0x8400c4e0`, the decoder loads the indication base and stores the consumer value (31 or 1535) at `base+8 = 0x2000a048`. These are guest CPU stores on synthetic indications at measured addresses, not peripheral assertions. The ACK word itself carries bit 16, at the wrong address to be host status. The other stores are local cursor, batch counter, and wrap-generation updates. See s1:154–209,288–364 and s8:525–558,935–938. |
| Radio source-only sibling | s8:475–487 resolves `0x8400c402 → 0x8400c412` through the same `0x3e904610` cell as the recorded remainder ACK. It is the every-fourth-entry ACK path, not executed in the two s1 receipts. The `AUIPC + ADDI` cell address is not itself the MMIO address. |
| Host publication | s2:11–19,47–71 and s7:7–13 place metadata, fence, owner store, fence and producer index in order. RX index addresses are `0x1ec0d188` and `0x1ec0d198`, not status or masks. The secondary exhausted retry pulses the index twice without publishing a packet. The scope has no raw per-store index PC/value here. The literal-root census resolves TX `+0xac/+0xbc` and RX `+0x188/+0x198` writes, not `+0x30/+0x34/+0x38`; indirect/nonliteral sites remain open (s2:93–105). |
| Host mask and clear intent | Stock resource `0x1e900000 + 0x30d000` gives host register base `0x1ec0d000` (s4:273–282,324–325; s5:37–41). Registration writes `0x10000` to `0x1ec0d034` and `0x20000` to `0x1ec0d038`. Scheduled `rxdone0/1` handlers with callbacks absent write those one-hot values to `0x1ec0d030` via `set_npu_hostadpt_reg+0x18` (s4:368–398; s5:65–86). That's write-one-to-clear-style acknowledgement intent, not proof of a physical clear or set. The selected `mt76_npu_irq_handler` is registered in s3:105–125; that shows neither a selected clear nor arrival. s2:73–82 starts polling directly. |
| Routing versus wire | s3:27–28,65–74,105–126,142–155 and s4:401–421: RX0/bit16 uses selected DT index 9, retail 0, SPI 118, GIC INTID 150; RX1/bit17 uses 10, 1, SPI 119, INTID 151. GIC cells are `[0, SPI, 4]` (level-high). The provider/retail slot stores are VIRQ-table writes; 701/449 are modeled Linux VIRQ values, not SPIs. Applying selected indices to the retail table gives 145/149, an offline wrong-layout control. The receipts explicitly disclaim wire/physical delivery (s1:3–5,24; s4:6–15,40,324,605). |

## Next location in existing evidence

- On the radio side, follow the ring pointer load at `0x8400c2c8` (`0x3e902aa0`) and slot generation-word read at `0x8400c2d8` through the tag check at `0x8400c2de` (s8:374–386). Find the writer of that slot in existing material; s1 supplies its input, not the physical producer. Separately, follow readers of the queue based at `*0x3e901f3c`: `0x8400c77a` loads the base, and `0x8400c96c/0x8400c96e` fill the 16-byte slot before `0x8400c976` stores state `4` (s8:775–788,957–978). Do not equate this `0x800`-wrap queue with the separate 128-slot s2 staging FIFO. The alternate `jal` sites at `0x8400c7e2` and `0x8400c900` enter `0x8400ac30`; no host-status effect of those callees is established here.
- On the host side, use the saved-trace boundary at `0x8400e6fa/0x8400e7da` (primary counterpart `0x8400a570`) into scheduler entry `0x8400f8be`, with writer `0x8400f528`; look for the effective-address store to `0x1ec0d188` and compare publication with the exhausted-retry case (s2:11–19,47–71). In **already captured passive evidence**, a discriminating record would independently attribute a pre-clear `0→1` transition of the relevant status bit to a producer, separate from mask/ACK stores, with matching delivery if claiming the SPI edge. Neither an index pulse nor an IRQ handler entry alone supplies that attribution. No new collection or probing is proposed by the tool.
