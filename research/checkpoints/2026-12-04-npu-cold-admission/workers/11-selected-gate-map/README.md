# core0 wrapper and cold-ring gate: offline audit

This is a read-only check of **selected vs native stock**, with **primary** checked as a second loader publication. It does not build or republish a pair, import `PrimaryGuest`, emulate instructions with a concrete machine state, or install or replace a gate. The only public output is a static report on stdout. Mutation tests never export or load a modified image.

## Inputs and usage

Use existing local artifacts; do not upload them. `--cache` is the already populated `primary_views` cache (s4): `selected/{CODE,DATA}` and `primary/{CODE,DATA}`. DATA is the checked loader's **runtime DATA**. `--selected-manifest` is the selected assembly manifest of the form emitted by s6:289–298, not `PRIMARY_PAIR.json` or a proposed cold-prefix manifest. `--gate-elf` is the existing linked `cold-rings` component of that selected assembly. Neither the actual artifact paths nor an independent cold-ring ELF digest are given in the catalogue. The audit refuses missing inputs; it does not fall back to deriving selected instructions from C. The Python API `audit(views, manifest, elf_bytes)` also accepts an already checked ordered `primary_views.inputs(cache)` result and independently binds it.

With Python 3.10+ and the repository's `pyelftools` dependency, from the proposal directory:

```sh
python -B selected_gate_audit.py --cache "$CACHE" --selected-manifest "$SELECTED_MANIFEST" --gate-elf "$GATE_ELF"
python -B test_selected_gate_audit.py
python -B test_selected_gate_audit.py actual --cache "$CACHE" --selected-manifest "$SELECTED_MANIFEST" --gate-elf "$GATE_ELF"
```

The unit tests need no local artifacts or `pyelftools`. `actual` first requires a fully successful audit, then tests deterministic failures including a mixed loader view, extent and ELF hash failures, and wrong instruction link, polarity, offset, fence mask, store width and return register. The semantic tests deliberately bypass the outer whole-view digest *only for their private instruction slices*, so detecting a wrong operation is not confused with detecting a different hash. Use `-B` to suppress Python bytecode files.

## Evidence available in the catalogue

| Site / property | Stock | Selected and primary obligation |
|---|---|---|
| `0x84000170` in `core0_main` | `jal ra,0x8400e330` (s8:16–25); caller link `0x84000174` | Match native bytes through, but **not including**, `0x84000188` |
| `0x8400e37a` (CODE offset `0xe37a`) | bytes `ef10804b`, `jal ra,0x8400f832` (s2:69, s6:151–155) | bytes `ef807348`, `jal ra,0x84047000` (encoding derived from s6:19,90–96,151–155); verify actual readback |
| Link | `0x8400e37e` | Same link. Prove a reachable decoded indirect return uses the incoming link with restored entry SP and `a0=0`; computing JAL's `pc+4` alone is not this proof |
| `0x8400e37e..` (s2:70–81,102–105) | Zero falls through to `0x8400e380`. Nonzero goes to `0x8400e3e6`, calls `0x840048f4` at `0x8400e3ee` with ROM format `0x8401cd7c`, then on normal return jumps from `0x8400e3f2` back to `0x8400e380` | Same native continuation. The diagnostic edge exists in bytes; it is not taken by the recovered zero-valued normal gate return |
| `0x8400e38a` (s2:71–81) | `sw` of `1` to `0x3e904708` after restoring the saved `s0` and wrapper caller link. Then unwind the frame and tail-jump to `0x840048f4` for the finish diagnostic (ROM args `0x8401cdac`, `0x8401c390`) | Same native word store, distinct from the gate feature byte and from any READY assertion |

The wrapper report includes the prefix lookup/diagnostic edges, the `s0=0x3e9030fc` calculation between the first two calls, lookup result stores, and the final three native work calls at `0x8400e36e`, `0x8400e372`, `0x8400e376` before the gate. The stock disassembly at `0x8400f832` (s7) polls `0x1ec0d0b0` and `0x1ec0d190`, rereads the bases, and installs the byte at `0x8400f8aa` **before** its last RX-base word store at `0x8400f8b6`. There is no fence in the shown stock body. This is not the selected gate.

The selected expectation from s3:30–39,83–95 is the following six **32-bit** read/value paths. The audit extracts the actual PCs, byte widths and values-as-expressions rather than using this table as a trace:

| Source MMIO address | Cache destination | Published value |
|---|---|---|
| `0x1ec0d0a0` | `0x3e904718` | `(word & 0x3fffffff)  0x40000000` |
| `0x1ec0d0b0` | `0x3e904714` | same transform |
| `0x1ec0d180` | `0x3e904710` | same transform |
| `0x1ec0d190` | `0x3e90470c` | same transform |
| `0x1ec0d0a4` | `0x3e904728` | unchanged count |
| `0x1ec0d0b4` | `0x3e904724` | unchanged count |

The sample leaf must use a full `fence iorw,iorw` after its snapshot effects. In the publish leaf, the six stores in table order must precede a second full fence (`0x0ff0000f`) followed by `sb 1` to `0x3e90472c`. The analysis follows the loaded words to the relative snapshot fields and then traces the publish argument in the gate entry's private frame. PC-relative direct calls (including AUIPC/JALR pairs), actual indirect return instructions and register/stack provenance are checked, not inferred solely from symbol names. JSON addresses are integers; extents are half-open, widths and lengths are bytes, and `bytes_le` is the little-endian encoding.

## Binders and limits

- s4/s5: four fixed SHA-256 checks on the actual ordered loader files; the report exposes their measured extents within the s6 apertures. No raw-DATA hash is accepted for a runtime DATA input. DATA is hashed and is not otherwise construed as a memory or MMIO snapshot.
- s6: project the inverse manifest edits into a private stock CODE byte view and require the **exact** stock length (122,336 bytes) and stock SHA-256. Validate the selected manifest against checked CODE. Bind the whole ELF digest to its manifest row; independently bind the exact `.cold_ring` extent, section digest and byte-for-byte equality to both loader CODE views. Decode only bounded linked extents. The ELF digest and symbol metadata depend on the local manifest, not on an independent ELF pin supplied in the catalogue.
- The entry proof over-approximates conditional branches; a structurally reachable site is not necessarily executable from reset or from an observed state. Normal-return edges for opaque callees assume the RV32 ABI and caller-frame preservation except the modeled epoch output and snapshot operations. `bound`, `valid`, `same`, admission/barrier bodies, IRQ delivery, and any copy routine internals are not proved. The sample provenance is by callsite, not by a real epoch or physical memory owner. Unsupported call, ISA or compiler layouts are refused rather than guessed.
- s3:104–150 describes the source guards, refresh re-sampling, publication/idle, and RUN confirmation. No predicate was forced or instantiated by this audit. No accepted/armed state, readiness, successful physical ring ownership, actual start, or fence visibility is demonstrated. No mapped MMIO view means **unavailable**, not zero (s1:3,9).
- In this proposal session, only s1–s9 excerpts were inspected. The known native facts above come from the provided disassembly and arithmetic; the selected semantic contract comes from s3. The actual cached publication blobs, manifest, and component ELF were not inspected here, so no selected helper PC/section digest or successful audit/test execution is reported.
