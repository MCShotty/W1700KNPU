# Band-ring binding checker (W23)

**Result:** The native listings resolve the two logical writer arms and the CPU addresses of their pointer cells and cursors. They do not resolve the contents of those cells, the physical band register blocks, or a mapping from a native band to an r7 host queue. The r7 host adapter has a positive *modeled* address/owner mapping of its own. Retail and W22 add dimension and replay evidence, not the missing native mapping.

## Run

Use Python 3.9 or later, standard library only. Keep `band_native.py`, `resolve_band_rings.py`, and `test_band_rings.py` together. From the proposal directory:

```sh
python3 resolve_band_rings.py --project-root /path/to/project-checkout
W23_PROJECT_ROOT=/path/to/project-checkout python3 -m unittest -v test_band_rings
```

The checker opens only the catalogue receipts s5, s6, s7, and s9 at their project paths. It checks s5/s6 whole-file SHA-256 against the input identities in s7, then checks the ordered observations and selected provenance and scope fields. It uses curated operands from s2–s4 and the address/owner rule from s8; it does not import or execute project capture scripts. Success prints structured JSON (addresses are integers, `null` means not evidenced); a missing or contradictory receipt exits nonzero. Semantic mutation tests run after loading the original pinned bytes so they exercise specific checks rather than merely detecting a changed hash. The receipt tests skip only when no root was requested and none of the receipts are present in the current directory. An explicit root must contain all four files.

## Native resolution — static RV32 relationships

In s2 `f1ea`, the load from input word 0 through `a3`, `srli 25`, `andi 1` and `bnez` choose the writer arm. The other bits of the five-bit field contribute metadata and are not a band number (s2:187–191,223–237,257–280). The band is also stored through the caller's band-output byte. `band_native.py` calculates each cell with `u32(PC_of_AUIPC + (hi20 << 12) + signed_low_imm)`, e.g. `u32(0x8400f230 + 0xba8f3000 - 0x44) = 0x3e9021ec`. The pointer cells are addresses of `lw` operands, **not the loaded bases**.

| Logical band | Writer arm | Descriptor base cell; stride; mask | TXWI base cell; stride | Mutable cursor cell | Register block base cell |
|---|---|---|---|---|---|
| 0 | `0x8400f26c` | `0x3e9021ec`; `0x10`; `0x1ff` | `0x3e901f38`; `0x80` | `0x3e903978` (`u16`) | `0x3e904700` |
| 1 | `0x8400f2e6` | `0x3e90459c`; `0x10`; `0x3ff` | `0x3e902abc`; `0x80` | `0x3e9021f4` (`u16`) | `0x3e9046fc` |

- **Writer.** Two distinct `lw` bases plus the same loaded cursor shifted by 4 or 7 give the two entry addresses. Current and next descriptor checks use the sign of word `+4` in the 16-byte descriptor. The next probe uses `(cursor+1)&mask`; **on success** the code reloads the halfword, increments in 16 bits and stores zero if the result exceeds `0x1ff` or `0x3ff`. Thus 512 and 1024 are the respective CPU index spans, not measured device depths. The write of the TXWI address masked by `0x1fffffff` into descriptor word 0 is a separate computation, not a translation for host DMA or register addresses (s2:207–237,265–315,316–350,422–455).
- **Control `+8`.** For argument 0 or 1, s3 `f1b4` loads that arm's register block pointer, `lhu`s the same cursor and stores the zero-extended value as a **32-bit word** at the loaded pointer `+8` (`f1c8` or `f1e6`). Other argument values return without a store. This is cursor publication, not proof of enable or hardware acceptance (s3:27–44). It is not the writer's descriptor word at `+8`.
- **Peer `+12`.** The writer's `dmaindex` diagnostics read a word at the same loaded block pointer `+12` (`f474`/`f488`, s2:391–404). The worker s4 independently uses the same pointer and halfword cursor for each arm, with `0x1ff`/`0x3ff` in its wrap-distance calculations. It loads **32 bits** at `+12`, saves the low 16 bits, and pairs the distance with service calls using the corresponding argument 0 or 1 (s4:128–131,151–248). This establishes a peer-index role in CPU code, not who produces that value on hardware or when a descriptor retires.

## Direct receipt values and their modeled scopes

**s5/s8, r7 host-side publications.** s8:21–48 observes the original ARM `regmap_*` service forwarded through the wire peer's exact memory object, and s8:51–67 checks that this is the reset-born owner at wire 301 and stops before the hardware caller. For a receipt offset `o`, the ARM regmap address is `0x0030d000 + o`; the forwarded modeled RV word is `0x1e900000 + (0x0030d000 + o)`. The base event's **value** is a DMA word, not that RV register address or the ARM `q`/`desc` pointer. Within this one owner the checker matches each base event to a unique row by the DMA word, then checks count and stride. It does not select a queue by its label.

| s5 row label | Offset | Modeled RV base-register address | DMA word written | Count / host stride (bytes) | After wire |
|---|---:|---:|---:|---:|---:|
| `tx0` | `0xa0` | `0x1ec0d0a0` | `0x83040000` | 1024 / 208 | 12 |
| `tx1` | `0xb0` | `0x1ec0d0b0` | `0x83a80000` | 512 / 208 | 301 |
| `npu-rx0` | `0x180` | `0x1ec0d180` | `0x83038000` | 512 / 24 | 23 |
| `npu-rx1` | `0x190` | `0x1ec0d190` | `0x8303c000` | 512 / 24 | 23 |

s5 records count writes at each block's `+4` and `+8` resets to 0. The RX blocks have `+12` reset writes and zero readbacks; the TX blocks have **no** `+12` value in this receipt. The three B0-block events first appear between `band1.before` and `band1.after` (13 → 16 events at wire 301); `band2` adds none in the selected window. The `hardware-start-test` event stage does not mean hardware started. These values are observed in modeled storage; they are not observations of the native publisher, native mutable cursor values, or a running peer. See s5:5–231,319–440,654–763 and s8:26–78.

**s6/s7, replay rather than runtime identity.** Retail executes two native ARM post-allocation slices with synthetic DMA and mapped MMIO, not full module initialization. Its two host TX blocks each use 1024 × 208, with bases `0x83080000`, `0x830b4000`; its two RX blocks each use 512 × 24, with bases `0x83040000`, `0x83043000`. The second base in each slice is the supplied base plus count × stride (s6:12–149). W22 samples `[A0,B0,180,190,A4,B4]` twice and stores the six words twice. That samples the four bases and **only the two TX counts**, not RX counts or any `+8`/`+12` fields. The s7 byte references and ordered input words support replay of those specific s5 and s6 inputs. The s5 vector passes `(1024,512)`; the unmodified retail vector `(1024,1024)` fails `tx-count`; changing only the last count to 512 passes with the *retail* bases still intact. `same=1` is not validity, and `active_gate_executed=false` and `physical=false` remain in scope (s7:2–6,352–523,610–695). The remaining controls check recorded fit/overflow, alignment, missing base, and overlap outcomes; the checker is not a reimplementation of the W22 gate.

**s9, bounded STOP evidence.** The six host-configuration monitor addresses match `0x1ec0d000 +` the s7 offsets, a comparison of address conventions. `rx_ring_publication` lists `0x1fb50908/0x1fb5090c` and `0x1fb50918/0x1fb5091c`. Subtracting the offsets gives apparent block starts `0x1fb50900` and `0x1fb50910`, but these are monitor entries, not samples of either native pointer cell. There were no reported intersections with any monitored class in the selected hart-0 callbacks 8–10; recorded external stores are to other addresses. Neither the monitor name nor the selected CODE identity supplies a live owner join. This does not establish absence of accesses elsewhere, independent bus-master drain, or physical completion (s9:2–454,455–507).

## What the checker will not bind

The native counts `(512,1024)` tempt a reversed pairing with the host TX counts; 512 also matches both host RX queues. The native descriptor and TXWI strides are not host queue strides. Even **exact** equality of the retail RX synthetic `0x83040000` and the r7 TX0 DMA word is not an address-space or owner witness. Phase or band labels, monitor shapes, a mask, and equal firmware IDs are not substitutes. Tests target those coincidences, swapped native roles, non-forwarded or ambiguous host rows, equal replay words at the wrong offsets, and a spurious STOP intersection.

An actual bind would need the pointer/cursor values associated with these native cells in an identified generation, and evidence tying the loaded addresses and relevant translation to the same register/DMA instance and owner. Physical control acceptance, the producer of the peer index, and per-engine final retirement each require separate observations. None is supplied here. This is a source-and-receipt proposal: no raw CODE was opened, no new experiment or test was executed here, and no production file, gate, or device was modified (s1:3–7).
