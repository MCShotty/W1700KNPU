# W26 incoming routes — offline evidence join

`w26_routes.py` decodes RV32 little-endian transfers at instruction boundaries in immutable flat CODE. `actual_routes.py` also joins two local CODE snapshots to the linked W26 ELF and existing receipts. Neither module runs firmware or imports a receipt producer. `w26_routes.s` is an addressed assembly transcription with no emitted code.

## Native incoming edges

| Owning entry | Site | Destination | Instruction | New `ra` / continuation | Source |
|---|---|---|---|---|---|
| `0x84000164` | `0x8400016c` | builder `0x84004e76` | `jal x1` (4 bytes) | `0x84000170` | s2:16–20 |
| builder | `0x84004ec8` | getter `0x84005200`, `a0=0x8a` | `c.jal` (2 bytes) | `0x84004eca` | s4:74–82 |
| builder | `0x84004eec` | getter `0x84005200`, `a0=0x12` | `c.jal` (2 bytes) | `0x84004eee` | s4:89–94 |
| builder | `0x84004f2a` | getter `0x84005200`, `a0=0x1d` | `c.jal` (2 bytes) | `0x84004f2c` | s4:114–116 |
| `0x84009960` | `0x84009992` | reinitializer `0x84004e1c` | `jal x0` (4 bytes) | **None written** | s3:33–37, 48–52 |

The link column describes the architectural write, not an observed return. On the visible outer-frame path, the reload at `0x8400998c` and stack pop leave the **outer caller's** `ra` for `0x84004e1c`; `0x84009996` is not a link. The reinitializer acquires twice (links `0x84004e2c`, `0x84004e38`) and releases A (link `0x84004e66`). It restores its incoming `ra` and releases B via `jal x0` at `0x84004e72`, not via a link to `0x84004e76` (s5). The scopes of the builder and reinitializer differ: the builder constructs both tables; the reinitializer fills only the `0x4000`-halfword table, not the separate regular table (s1, s4–s5).

`join_routes(CodeImage(data, base), extra_ranges=(), expect_sha256=None)` checks the five edges, helper context and listed getter-setup/frame witness slices. `iter_instructions` and `iter_transfers` accept a declared, half-open instruction span. The default spans come from s2–s5 and exclude the terminal `ret` spellings in s2/s4 for which no following PC gives the width. `--range START:END` adds a caller-declared span, not boundary discovery. The sweep leaves register jumps unresolved, including return forms and adjacent `auipc`/`jalr`, and does not enumerate conditional branches as calls. Additional visible jumps are candidates, not a complete caller set or a reachability proof. Pins check identity, not provenance; witness matches do not prove path feasibility or stack integrity.

## Local artifact join

`join_actual(**actual_inputs())` returns a JSON-compatible report. `actual_inputs()` reads existing regular files only. Use `W26_HERE` (checkpoint with `PAIR.json`, `BOOT.json`, `RESET.json`) or `W26_ROOT` (checkout root, from which the checkpoint path is derived). `W25_HERE` defaults to the sibling checkpoint `2026-12-05-npu-id-return` and supplies its `PAIR.json` and `BOOT.json`. `W26_PARENT_CODE`, `W26_CHILD_CODE`, and `W26_ELF` name the already-exported W25 CODE, W26 CODE, and linked `pool.elf`; no DATA files or rebuild are needed. The flat CODE base is `0x84000000`. These paths and artifact roles come from `pool_pair.views` and the export in s8:105–125. In particular, the W25 predecessor comes from **W25's candidate row**, not W26's `loader.rows.parent`.

- **Bytes and links.** The adapter pins the snapshots to their candidate copy and build digests. It checks the ELF section payloads and symbol spans against `PAIR.json` and CODE, including absence of other CODE changes. Each hook is a four-byte native `sh` in W25 and `jal x0` dispatch in W26. Each dispatched route contains a linked `jal x1` to the named C body and a final `jal x0` rejoin. `pool_pair.validate`, s8:46–66, and the source/linker layout s19–s20 define the checks. These are internal continuations, not new public boundaries.

  | Loop | Dispatch site → route entry | C-call link | Native rejoin |
  |---|---|---|---|
  | small | `0x84004ed2` → `0x84059000` | `0x8405904c` | `0x84004ede` |
  | regular | `0x84004ef6` → `0x840590a0` | `0x840590ec` | `0x84004f02` |
  | zero | `0x84004f1e` → `0x84059140` | `0x84059194` | `0x84004f28` |
  | reset | `0x84004e42` → `0x840591e0` | `0x84059230` | `0x84004e4e` |

- **Recorded cold builder** (`pool_boot.inner`, s9:53–65, 89–126; s11; s18). In each cohort the receipt must show one hart-0 public entry with `ra=0x84000170` and return at that continuation with `a0=0`. This agrees with the decoded wrapper call; the receipt hooks the entry and continuation, not the wrapper call instruction itself. All three original getter argument/link pairs must match. The parent must report zero C body entries and the child three, each joined to an ELF body entry, link and count. The join checks the `0x4000`, `0x7000`, `0x7000` fill counts, rejoin and store PCs, and deterministic fill digests. The newer `sequence`, if present, must match in both cohorts and account for three getters, three fills, 15 fixed stores and the recorded builder wait/read counts. An older receipt without `sequence` gets no expanded-sequence claim. `BOOT.json` is hashed for identification, not pinned to an earlier version: its `pair` and `previous` fields must bind to the supplied receipts, and its pre-CODE and runtime DATA digests must match the relevant loader rows.
- **Recorded standalone reinitializer** (`pool_reset.run_image`/`compare`/`describe`, s10:80–91, 122–146, 164–210; s13). `RESET.json` is a separate paired public-call receipt for healthy, pre-use CPU-owned fixtures. The ordinary synthetic caller calls `0x84004e1c` with continuation `0x46510008`. Release B inherits that link and the return is recorded there. The join checks the acquire/return/release marks, both successful single status-read paths, `0x4000` index stores and one child C reset entry per case. `pool_reset.compare` requires no parent C entry; the receipt serializes the child sources only. Neither prefix stops nor the optional handoff are needed here.
- **Bound on reset claims.** `0x84004e1c` has zero public entries in these two recorded cold cohorts. That is not a claim about other boot modes or later execution. The visible `0x84009992` tail is a static edge only. The standalone synthetic caller is not an observed caller of `0x84009960`, and the outer caller and reachability remain unknown.

## Commands

Python 3.10+, standard library only. In this directory, the baseline needs no network, hardware, ELF or CODE files; the fixtures are inline bytes and are never executed:

```sh
python3 -m unittest -v test_w26_routes test_actual_routes
```

With the local artifact paths above set, the optional suite and report are:

```sh
W26_ACTUAL=1 python3 -m unittest -v test_actual_routes.ActualArtifactTests
python3 actual_routes.py
```

For the narrower CODE-only check: `python3 w26_routes.py "$W26_PARENT_CODE" --child "$W26_CHILD_CODE"`. Omit `--child` for one image; `--base`, `--sha256`, and `--child-sha256` take explicit mapping or digest inputs. In Python, mismatches raise `EvidenceError`. Report PCs and register numbers are integers; a no-link write or an unknown destination is JSON `null` in its respective field.

No live reset, polling/quiescence execution, failed lock exercise, forced readiness/grant, injected indication, physical endpoint resolution, or vulnerability finding is performed. The join checks consistency of the supplied artifacts, not their authenticity, semantic equivalence of the firmware, or observations beyond the receipt windows. No tests, compilation, or deployment have been run for this proposal.
