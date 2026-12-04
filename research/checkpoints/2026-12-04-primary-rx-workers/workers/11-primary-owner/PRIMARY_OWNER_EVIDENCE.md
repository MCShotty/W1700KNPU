# Primary RX: selected setup evidence, not a runtime qualification

## Run the read-only report

Keep `primary_owner_report.py` and `primary_owner_pins.py` together. Python 3.8+ standard library only. From the repository root (adjust paths to the proposal scripts if necessary):

```sh
OWNER=research/checkpoints/2026-12-04-rx-staging-ingress/OWNER.json
STAGE=research/checkpoints/2026-12-04-npu-stage-consumer/OWNER_STAGE.json
python3 -B primary_owner_report.py "$OWNER" "$STAGE"
python3 -B test_primary_owner_report.py "$OWNER" "$STAGE"
```

The report writes JSON to stdout or refuses on stderr with exit 2. No replay, subprocess, device access, or writes to either input; `-B` also disables bytecode-cache writes. For import use `build_report(owner_path, stage_path)`. Tests use the real receipts and in-memory mutations; the semantic tests deliberately bypass the byte gate to exercise the stated invariants. These commands were not run in this proposal.

### Input identity

- **s4 (`OWNER.json`)**: raw SHA-256 `e9f052440a62fdb030be2520a83463abaa47b2a73ec529bcdd6cfb5c16ef9889`, recorded in s3:158 and emitted by the capture join (s5:54–59).
- **s3 (`OWNER_STAGE.json`)**: raw SHA-256 compared against `STAGE_SHA256`, determined before seeing either argument by hashing the complete s3 specimen in `primary_owner_pins.py` serialized as sorted, two-space-indented JSON with a final LF (s5:87–89). The catalogue does not publish a literal hash for s3. The report prints both verified hex digests. It does **not** hash a normalized copy of an input for acceptance, take an input-supplied expected hash, or confuse a transcript hash with a receipt hash.

The exact selected wire digest and source-lock digest must also match across receipts. s6:31–66 checks serial, request bytes, reply flags and reply bytes, and the selected constructor/setup cutoffs. s5:36–59 checks the same CPU, checks the callback rows, and requires equality to the existing full owner capture. Thus these are two views of the selected Linux/NPU setup owner, not 339 transmitted packets or new primary firmware. The report authenticates against the fixed receipt pins; it does not recompare the raw transcript or rerun either capture.

## Observed setup boundary

**Through #301**, the selected constructor is complete; all six primary, stats and secondary pointer cells are still zero. **#302–339** is the setup continuation. The values below are `cell → value` after the identified reply callback; the cells are 32-bit firmware words at `0x3e900000 + wire_table_offsets[name]` (s4:3–38,109–183,334–351; s6:19–24,51–70).

| Reply | Primary ring pointer | Lane stats base pointer | Secondary configuration |
|---|---|---|---|
| **304** | lane 0 `0x3e902aa8 → 0x3e8a6040` | `0x3e901f04 → 0x3e8610e0` | `staging0` `0x3e9045a0 → 0x3e8a9070`; outside s3’s layout |
| **305** | lane 1 `0x3e901f48 → 0x3e8a7858` | `0x3e901f18 → 0x3e8614e0`; base shared with secondary | `staging1` `0x3e904594 → 0x3e8a9670`; this is s3’s FIFO |

Both are `0x3f / 1`, `NCS2`, reply flags 7. The LE words at request offsets `+0x18/+0x2c` are `0x12a/0x10` and `0x12b/0x12`, respectively. The report decodes these discriminators from s4; neither a request word nor a reply flag proves a runtime geometry or delivery. The firmware cells for **#312** indication register base (`0x3e902a9c → 0x2000a040`), **#313** indication ring (`0x3e902aa0 → 0x3e836040`), and **#314** indication ACK (`0x3e904610 → 0x2000a050`) are a separate setup path. The `rro-ind` radio handoff records offset `0xa040` (s4:242–254); its native/host addresses are not interchangeable with the firmware ring pointer. Host RX cache cells remain zero in the receipt (s4:21–38).

In the stage watch (s3:3–96,169–624; s5:16–33,39–52):

- **Between replies, before #10:** secondary budget `0 → 3`, not a reply-10 effect. The full owner independently logs its recycle-list/other-stats change before #10.
- **In #305:** the watched FIFO and shared stats pointer appear; there is no corresponding stage-layout delta at #304. This does not undo or contradict the primary installs. s3 samples only `staging1`, a 128 × 12-byte FIFO with bit 0 of byte `+8` counted as ownership. From installation to terminal, its sampled digest does not change, the sampled owned count is zero, and the sampled secondary words are zero.
- **In #338, after an unchanged #337:** mode `0 → 3` and service `0 → 1`, only. s7:219–236,257–309 shows the separate start and feature gates. Both are zero in the observed snapshots. The start word (`0x3e904708`), mode byte (`0x3e9046f8`), service word (`0x3e9046f0`) and feature byte (`0x3e90472c`) are not primary index registers or an admission receipt.
- **Through #339:** same stage sample on both sides of #339 and at terminal. Eight parked words are 1, thirteen drain words are 0, admission is 0. This is the selected setup boundary, not worker release, READY certification or physical hardware.

## What cannot be measured by that stage watch

These are **static deductions about scope**, using the original RV32 instructions rather than decompiled C for widths and edges. The report enumerates the half-open byte ranges from s5’s fixed layout and its conditional FIFO and stats reads. The only shared setup cells are `staging1` and `stats1`. Neither primary descriptor window, neither primary index halfword, and no primary runtime stats word intersects the stage read set. The register and instruction roles are distinct:

| Primary claim to qualify separately | Why s3 does not measure it |
|---|---|
| Reaching `0x8400a3f6` from `0x8400e500`/`0x8400e510`, or equivalence of a proposed RV32 ILP32 implementation | No PC, call/return or proposed-image measurement in s5. s7:288–299 supplies static call/gate evidence only; s1:3–7 says a new primary pair was not present at intake. |
| Normal unowned-slot return; slot effects; lane-specific consumption and wrap | The primary slots are 12 bytes, ownership is bit 0 of byte `+0xa`, and the primary wrap is 512. Lane 0 can retire at most 256 slots per call and lane 1 at most one (actual callers 0/1). The primary index halfwords at `0x3e902cec` and `0x3e902aac` and both primary slot windows are absent from s5. The 128-slot FIFO and its producer/consumer cells are not substitutes (s2:142–215,231–235,298–301; s7:300–309,402–422). |
| Lane-specific counters/edges and width/sign behavior | s2 uses word counters at `+0x24` (owned), `+0x28` (signed negative ID), `+0x2c` (zero `lhu` length), `+0x30`/`+0x6c` (scheduler returned zero/nonzero), and `+0x14` (retired). s5:21–32 samples neither lane-0 stats nor any of these lane-1 words: the same lane-1 base is read only at `+0x88` and `+0x98..+0xc0` by fours. |
| The scheduler argument words, scheduler return vs an unreturned call, and later free/clear/index effects | s2:236–288 shows `0x8400f8be` with eight argument registers and a ninth word at `0(sp)`, including `lhu` at slot `+4/+6/+8`, byte flag fields and a loaded metadata word. Only returned calls select the zero/nonzero counter path; it reloads the low ID halfword for `0x84004d0e` before cleanup. No register/stack/helper trace exists in s3. No counter proves a caller returned from an unreturned call, or that any packet was delivered. |

The negative result is about **measurement**, not a claim that unobserved instructions never ran or that nothing changed between reads. No new observation or primary runtime validation was performed for this report.
