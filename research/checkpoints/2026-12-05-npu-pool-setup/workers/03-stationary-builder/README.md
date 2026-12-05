# Stationary cold-builder verifier

```sh
python3 -m unittest -v
python3 builder.py --parent "$W28_PARENT_CODE" --child "$W28_CHILD_CODE" --elf "$W28_ELF"
```

The flags default to those environment variables. Actual mode expects local, read-only flat CODE files at base `0x84000000` and an unstripped, linked little-endian RV32 ELF32 with the five builder adapter symbols. It pins the W27 parent to the SHA-256 in s1. It never substitutes `W28_SELECTED_CODE` implicitly; pass it explicitly as `--child` only if it is the W28 image to be checked against that ELF. The CLI emits a JSON summary or exits nonzero on missing input or a failed check. It does not print input bytes or write to the inputs.

The importable `verify_spans(parent, child, targets)` takes the two 212-byte slices and an independently supplied `w28_*_route` name-to-PC mapping. `verify_images(parent, child, elf)` takes full image and ELF bytes for structural checking without the full-parent identity pin. The CLI and `verify_actual` include the pin. Only the standard library is required.

## Stationary checks

- **Original:** the literal encodings in `builder.py` are derived from the fixed-VMA RV32IMAC assembly in s3 and the instruction PCs in s2. They cover `[0x84004e76, 0x84004f4a)`. The checker verifies all 69 instruction starts and widths (32 compressed, 37 full width) in the original, parent and child.
- **W27:** overlay the three inherited W26 `jal x0` words on the original. Their preimages and exact four-byte SHA-256s are checked against s4. Compare the *entire* reconstruction to the parent.
- **W28:** overlay only the five builder redirects on that reconstruction, with targets assigned by ELF symbol name, never derived from the child's jumps. Compare the *entire* reconstruction to the child. In full-image mode the named route extent (first instruction for an unsized label) must also match CODE in `[0x8405b000, 0x8405b800)`. Every byte outside the verified builder, W28 window and four-byte standalone hook slot must match the parent. This covers the whole inter-function gap and the inherited fill payload.
- **Unchanged transfers:** all three actual RV32 `c.jal` instructions at `0x84004ec8`, `0x84004eec`, `0x84004f2a` target `0x84005200` and link to `0x84004eca`, `0x84004eee`, `0x84004f2c` respectively. The first two links enter W28 pointer hooks without those hooks overwriting `ra`. The wait at `[0x84004f02, 0x84004f1a)` still polls slot `0x3e90469c`; the zero path still passes `100` to the original 32-bit `jal ra` at `0x84004f12` (`0x8400420a`, link `0x84004f16`), reloads and retries if zero. The epilogue still sets `a0=0`, repairs `sp` and executes `c.jr ra` at `0x84004f48`.

## Retained but skipped bytes

Low 16 bits of CODE addresses are shown below. The word at each hook is **replaced**; a retained tail starts *after* that word, remains byte-exact, and is skipped on normal entry in the modeled flow.

| Hook | Route / rejoin | Retained tail and original role |
|---|---|---|
| `4ed2` | W26 small `0x84059000` / `4ede` | `[4ed6,4ede)` index/pointer increments and loop back edge |
| `4ef6` | W26 regular `0x840590a0` / `4f02` | `[4efa,4f02)` index/pointer increments and loop back edge |
| `4f1e` | W26 zero `0x84059140` / `4f28` | `[4f22,4f28)` pointer increment and loop back edge |
| `4e78` | `w28_boot_route` / `4ec6` | `[4e7c,4ec6)` inline descriptors, stack adjustment, `a0=0x8a` and caller `ra` save. The adapter owes the original frame/argument setup; the initial `c.li` at `4e76` and the `s0` save at `4ec6` stay live. |
| `4eca` | `w28_small_ptr_route` / `4ece` | None: exactly the old small pointer store was replaced. |
| `4ee4` | `w28_small_clear_route` / `4eec` | `[4ee8,4eec)` second cursor clear (`gp+0x7d8`). The argument preload and first clear's address preparation preceding the hook stay live. |
| `4eee` | `w28_regular_ptr_route` / `4ef2` | None: exactly the old regular pointer store was replaced. |
| `4f34` | `w28_finish_route` / `4f44` | `[4f38,4f44)` second AUIPC and final two halfword clears. Caller `ra`/`s0` restores and first AUIPC precede the hook and stay live. |

The verifier decodes the native branch targets and walks each verified span from `0x84004e76`, modeling both outcomes of native conditional branches, native calls returning to their links, and adapters returning control at their documented rejoins. Under that contract the reachable counts are 69 / 61 / 36 for original / W27 / W28, and no other native instruction starts are skipped. This is not a proof about arbitrary incoming edges or about execution of off-span code.

## Evidence and limits

- s1 lines 3–7 and 11: image base and parent identity, window, adapter names and rejoins, and local inputs. s2 lines 57–125 and s3 lines 17–105: native layout and assembly, including real calls, wait and epilogue. s4 lines 7–31 and 62–125: W26 preimages, hook hashes, and compiled fill symbols.
- The catalogue supplies listings and metadata, not actual parent/child/ELF byte streams. The original encodings are reconstructed, not independently assembled here. The tests use synthetic flat images and a synthetic linked ELF; neither those tests nor the actual-input check were run in preparing this proposal.
- This is a static check, not runtime ABI or store-order validation. It does not prove that adapter bodies implement their contracts, that the wait ever finishes, or that the supplied ELF is authentic. The standalone initializer and unrelated lifecycle behavior are out of scope. No hardware, network, or deployment is involved.
