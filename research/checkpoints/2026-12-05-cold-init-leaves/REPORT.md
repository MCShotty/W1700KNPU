# Three cold-start functions rebuilt and booted

The [firmware sources](../../../firmware/npu/cold-init) replace three calls made by the previously qualified [cold wrapper](../2026-12-04-npu-cold-admission/REPORT.md). Only the experimental wrapper calls these versions. The original helper bodies, the selected cold-ring gate, both RX publication fences and the production source lock remain unchanged.

| Routine | Original entry | Reconstructed behavior | Final bytes |
| --- | --- | --- | ---: |
| L2 initialization | `0x8400d1a0` | Diagnostic, mode-register write, real aligned 256 KiB clear; preserves the clear return in a0 | 56 |
| Queue-table initialization | `0x8400d1d4` | Initializes sixteen rows with original store widths/order and passes through the selected ID lookup result | 230 |
| Auxiliary-ring initialization | `0x8400981c` | Initializes 2,048 descriptors with the original byte/word order; three separate control-register read-modify-writes, then registration | 250 |

**Loader.** The final [pair receipt](PAIR.json) binds a repeatable ELF, 536 linked RV32 bytes and three decoded call relocations inside the parent prefix. Selected CODE, raw DATA and the selected manifest were not overwritten. The actual C loader accepted the matched experiment twice, rejected all five mismatched or corrupted combinations before copy/exposure/I/O, and the production checker rejected selection. CODE SHA-256: `27be42175bf845f0580f2897176a6b0712eed65ff91200ee1f42e5ec44ee701c`.

**Native comparisons.** Each routine on the published CODE matched the selected native interval for three distinct seeds. The ordered outer streams contain 3, 174 and 6,164 events respectively. Register values changed between reads in the auxiliary test. The aligned clear also ran the actual RV32 memory primitive, issuing 65,536 zero-word stores with intact canaries. [Isolated comparisons](LEAVES.json) use a separate 540-byte test link with different register allocation; it is not the 536-byte firmware. Three hosted C suites and eleven independent oracle tests cover the expected and refused traces.

**Real reset, offline.** The [reset capture](BOOT.json) starts from loader-published CODE and provisioned DATA, with no ELF installed after the copy. Hart 0 executed each replacement in order, issued the full clear, registered the auxiliary handler and entered the original selected gate with link `0x8400e37e`. All eight harts parked; the coordinator did not reach the after-gate instruction. The first draft of the observer expected the end of the L2 clear at the *old* table initializer. The qualified observer stopped and resumed at the actual relocated guest PC and verified all zero writes and the complete range before continuing. No guest PC was mapped back to an address it did not execute.

**Independent inspection.** [Ghidra](GHIDRA.json) found three load/store pairs in the actual linked auxiliary routine. Both native differential and reset measurement observed three distinct reads and three writes at `0x1fb50a04`. Handler registration was observed; interrupt delivery was not established.

**Delegation.** [Four direct workers](WORKERS.json) supplied three implementations and an independent oracle. One local runner was interrupted by the WSL restart, and another completed submission lost its proposal bytes. Their continuations finished, and the final artifacts are bound by digest. No other model or V2 worker was substituted.

**Recheck.** With the verified local input cache available, run `leaf_machine.py`, `leaf_pair.py` and `leaf_boot.py` against their receipts. The latter creates a private tmpfs cache from the checked loader when needed. None of the three commands flashes or selects firmware. Host ring admission, a physical generation-specific drain, radio readiness, current FIT and real client traffic remain open.
