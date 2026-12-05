# W28 RV32 register joins

`joins.py` is a standalone, standard-library checker for six native cuts: one standalone invocation and five cuts in one cold-builder invocation. It compares all 32 GPRs at each **pre-instruction** rejoin against the native slice projected from the measured site, and checks the cold native frame's two saved words. It consumes already-collected CPU-only observations, not firmware, device state, or execution controls.

```sh
python3 -m unittest -v test_joins
python3 joins.py candidate.json
python3 joins.py candidate.json --parent parent.json  # optional, like-for-like observations
```

## Native contract

All GPRs not listed in the delta column retain their exact site bits, including caller-saved temporaries. The RV32 AUIPC calculation uses each original instruction's own PC (including bit 1), not the adapter PC or a rounded address.

| Cut | Site → rejoin | GPR delta |
| --- | --- | --- |
| `stand` | `84004ccc → 84004d0c` | `a1..a5 = 28,29,19,20,0x3e901bc4`. Original `a0`, `ra`, and `sp` are unchanged; there is no native local frame. |
| `boot` | `84004e78 → 84004ec6` | `sp -= 16`, `a0 = 0x8a`, `a4 = 0x3e901eb4`, `a5 = 0x3e901ebe`. The site has `a5 = 28` from `4e76`; all other site lanes still equal the caller's. |
| `small_ptr` | `84004eca → 84004ece` | None; `a0` is the observed first getter result. |
| `small_clear` | `84004ee4 → 84004eec` | None; site and rejoin have `a0 = 0x12`, `a5 = 0x3e901ee0` from the AUIPC at `4ee0`. |
| `regular_ptr` | `84004eee → 84004ef2` | None; `a0` is the observed second getter result. |
| `finish` | `84004f34 → 84004f44` | Only `a5`: `0x3e901f30 → 0x3e901f38`. Raw third result is still in `a0`; original `ra`/`s0` have already been reloaded, and `sp` still points to the allocated frame. |

- At `4ec6` **before** the native `c.swsp s0`, `[frame_sp+12]` already holds the caller's `ra` from `4ebc`, and `[frame_sp+8]` still holds the pre-allocation bytes. At first getter entry the latter holds the caller's exact `s0` bits. The GPR `ra` there is `0x84004eca` from the compressed call at `4ec8`, not the word saved on the stack.
- The checker keeps both saved words anchored until `finish.join`, and checks `gp`, `tp` and callee-saved bits through the cold checkpoints, accounting for `s0` becoming `0x3e90469c` before the last getter and being restored by `4f2e`. Getter entries have `a0 = 0x8a, 0x12, 0x1d` and links `0x84004eca, 0x84004eee, 0x84004f2c`, respectively. A return *PC* does not imply a particular volatile `ra` GPR after that getter. The checker matches the known short spans into the first two getters and from the last getter return to the finish site without guessing getter or wait effects.
- At the cold native `ret` (`4f48`), the original tail has set `a0 = 0` and popped the frame. `pre_ret_abi_diffs(kind, entry_gpr, ret_gpr)` is the weaker public check: `sp`, `gp`, `tp`, `s0..s11`, the link needed by that `ret`, and cold return value zero. It does **not** require void `a0` or temporaries to match on public return. `ra` is checked as the required native `ret` link, not as an ABI callee-saved register. An ABI pass cannot waive a strict-join failure.

`native_effect(name, gpr, slots)` also projects the ordered non-stack stores as `(address, byte_width, value)` tuples, including the distinct descriptor AUIPC PCs and `gp` displacements. Those are reference effects; the snapshot checker does not assert an observed data-store sequence.

## Local input contract

Use `check_trace(doc, parent=None)` from a local observation harness, or the JSON CLI (read-only, at most 64 KiB per file). Supply a JSON object with exactly `stand` and `cold` arrays, selecting one invocation of each. The arrays must contain these PCs in capture order (hex shown here, **JSON integers** on input):

```text
stand: 84004ccc 84004d0c
cold:  84004e76 84004e78 84004ec6 84005200
       84004eca 84004ece 84004ee4 84004eec 84005200
       84004eee 84004ef2 84005200 84004f2c
       84004f34 84004f44 84004f48
```

`STAND_POINTS` and `COLD_POINTS` export the labeled order. Each row has `pc` and `gpr` (32 unsigned 32-bit integer words in `x0..x31` order). Each cold row **except** `84004e76` and `84004f48` also needs `frame: {"addr": ..., "le": "..."}`. Take `addr = cold_entry_sp - 8` and read eight contiguous bytes from the local snapshot there; encode them as 16 hex digits. This is `[frame_sp+8]` then `[frame_sp+12]`, little-endian, even at `boot.site` before `sp` moves. The other rows omit `frame`. Capture the GPRs and frame bytes together, from the same invocation and before the instruction at `pc` executes. At the repeated getter PC, keep the distinct calls in order, not just one row keyed by PC.

Use the real opaque result words from the supplied observation (`4eca`, `4eee`, and `4f2c`); do not inject getter returns or other inputs to build an actual observation. The included synthetic vectors are unit controls only. A matched parent file must pass the same oracle, then all GPRs are compared at corresponding PCs, including entry; initial scratch words may differ across runs. Without a parent the verdict is conditional on the measured inputs, not a claim of full-run equality. The CLI exits nonzero on malformed or mismatching input.

## Evidence and limits

- `s1:3–7,11` specifies the cuts, strict GPR policy, original getters and local-only validation. It does not define a GPR/stack observation export format; the schema above is this checker's input.
- `s2:20–40` gives the standalone literals, AUIPC PCs and native `ret`. `s3:57–94,101–125` gives the cold split, calls, resident `s0`, late reloads and tail. The projections are derived from these listings. `s4:38–39,64–76` illustrates prior complete GPR snapshots/comparison for the separate fill loops; it is not evidence of these six routes executing.
- This checks sampled boundaries, not instruction execution provenance, persistence of private scratch, transient or same-value writes, loop/ready/wait behavior, or actual resumption at a caller PC. Native padding and adapter scratch are out of scope. The collector is responsible for authentic, same-invocation snapshots; no production edits or device contact are involved.
- `test_joins.py` uses independent expected literals, single-lane input changes and single-lane rejected corruptions at every join. It also tests independently changed raw result words, the split save and getter links, weaker ABI acceptance, and local JSON input. Neither these tests nor host-input validation were executed in the proposal environment.
