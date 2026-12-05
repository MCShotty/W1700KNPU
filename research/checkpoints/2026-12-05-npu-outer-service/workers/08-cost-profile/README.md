# Ordinary outer RX instruction profiles

`rx_pc_profile.py` compares **guest instruction visits**. It takes an immutable flat CODE image, a guest base, the public PC, executable extents, and ordered half-open PC spans from that invocation. `host_adapter.actual_inputs()` applies it to the canonical `outer_run` CPU fixtures. Neither module installs, modifies, or selects firmware.

## Offline API

- Build a `CodeLayout` separately for each image. An optional `expected_sha256` guards its identity. An `Extent(role, start, end)` owns only the linked text in `[start,end)`. Multiple extents can have the same role. The names `outer` and `selector` designate outer-owned instructions; other roles designate helpers.
- `Span(start,end)` says that *every* instruction in that contiguous byte span was visited, in ascending PC order. Start a new span at a taken transfer or noncontiguous visit. `Span.visit(pc,width)` specifies one observed instruction with an independently supplied width. Supply spans in execution order and repeat spans for repeated visits. The first visit must be to the public PC. Neither the caller nor its continuation goes in the trace.
- Lengths are read from the linked bytes (little-endian RV32 with 16- and 32-bit encodings). A 32-bit instruction may start at `pc % 4 == 2`. The profiler rejects mid-instruction starts, cut instructions, width mismatches, unowned PCs and longer encodings. It does not count address-space gaps, data, alignment bytes outside the declared text, or any unvisited instruction.
- `by_role["outer"]` is body-only. `outer_exclusive` is body plus any public/selector work. `inclusive` adds all helper visits, including the empty-delay helper. The width bins `"2"` and `"4"` count instructions, not bytes. An optional `Iteration(key,start,end)` selects a half-open interval of **zero-based dynamic visit ordinals**, not bytes or PCs. Use matching keys across sides even if the ordinals differ. The same accounting applies within each window. The caller of the API supplies the logical iteration boundaries; the library cannot infer an attempt, success, or empty result from PC spans alone.
- Set `returned=True` only with independent evidence of a verified outer return to the caller. Otherwise the counts describe a prefix. An unclosed or partly observed iteration is a prefix; a window with no observed visits is missing. Pass `None` to `compare_profiles` for an absent invocation; this is different from a known empty prefix and from zero visits to a particular helper in a complete invocation. The comparison reports child minus parent only when both rows are complete (which can hold for a closed iteration inside a longer, incomplete invocation).

Example (in-memory text; no emulator is used):

```python
from rx_pc_profile import CodeLayout, Extent, Iteration, Span, compare_profiles

# c.nop, 32-bit nop at a halfword boundary, c.jr ra
code = bytes.fromhex("0100 13000000 8280")
layout = CodeLayout(code, 0x100, 0x100, [Extent("outer", 0x100, 0x108)])
full = layout.profile([Span(0x100, 0x108)], returned=True,
                      iterations=[Iteration("attempt", 1, 3)])
prefix = layout.profile([Span.visit(0x100, 2), Span.visit(0x102, 4)],
                        iterations=[Iteration("attempt", 1, 3)])
comparison = compare_profiles(full, prefix)
assert comparison["parent"]["inclusive"] == {"2": 2, "4": 1, "total": 3}
assert comparison["iterations"]["attempt"]["child"]["status"] == "prefix"
assert comparison["child_minus_parent"] is None
assert compare_profiles(None, full)["parent"]["status"] == "missing"
```

`test_rx_pc_profile.py` includes a paired synthetic example with a native body, a relocated body, selector work and repeated helpers. The stale native text is still present in the child image but is not its body. In that example the first marked iteration has two outer instructions and five inclusive visits on either side, even though the ordinals differ. The tests also cut a second iteration inside `pop` and distinguish it from a missing later window.

## Canonical host check

With the canonical modules bound on the offline host, the entry point is:

```python
from host_adapter import actual_inputs

summary = actual_inputs()
assert summary["passed"]
assert summary["cases"]["delay-empty"]["matches_runtime_profile"] == {"parent": True, "child": True}
```

The adapter reads `outer_run.p.views()` and the matching local link receipts. It does **not** link, build, export, or update anything. Its deterministic sample is `one-r0`, `mixed-eight`, `empty-on-eighth`, and `delay-empty`, with a fresh canonical `Runtime` for each side, using `outer_run.setup`'s existing in-memory fixture. It extends the existing code hook to retain `(PC,width)` visits from the normal public invocation. It starts at `0x84009da4`, omits both fixture-caller instructions, and treats the validated continuation hook as a stopping witness, not an instruction visit. Base `Runtime` errors or an absent verified return fail the check.

| Ownership | Extent / evidence |
| --- | --- |
| W23 outer body | `[0x84009da4,0x84009fc8)` (s2, s4) |
| W24 public/selector | Public thunk and the three visited instructions starting at `0x84058800`. The linked dispatch section is 20 bytes; normal ring 0/1 runs exclude the last two fallback instructions (s4–s6). |
| W24 outer body | `0x84058814`, 490 bytes in the checked link (s5, s6, s8), not the old native body or the reservation window. |
| `pop` | `[0x84004c16,0x84004ccc)` (s2–s4) |
| `forward` / `publish` | Linked C text at `0x84057400` (514 function bytes) / `0x84057200` (48 bytes). The forward constants and patch sites are not helper text (s1, s3, s4). |
| `empty-delay` | `[0x8400bad6,0x8400bae6)`, a separate native helper (s4). |

The adapter checks the CODE digests, section digests and matching ELF identities in the link receipts, and rejects W24 byte changes outside its three linked sections. It independently re-attributes visits by linked extent and compares the two width counts for *each* category against `Runtime.profile`, including zeros, the selector, and the exclusive and inclusive outer totals. The comparison is not derived from the counter it checks. The summary contains only bounded per-case counters/deltas, fixed extent and identity metadata, and the CSR input boundary. Binding errors and mismatches raise rather than reporting success.

If already present, `outer.elf` in the canonical outer export/cache (s5) and `forward.elf` in the canonical forward export/cache (s1) are checked directly with pyelftools. Existing local exports may also be selected with `cache=`, `outer_elf=`, `forward_elf=`, or `publisher_elf=`. Direct checks bind the ELF digest, RV32 format, relevant section bytes, and outer/forward function symbols to CODE. If a container is not available by default, its checked link identity is still bound through the receipts and matched CODE section bytes, and `elf_file_verified` explicitly remains `false`. No artifact generation is required by this adapter.

**Emulated CSR-input boundary:** At the `pop` entry, canonical `Runtime` handles linked `csrrs a2,mhartid,x0` (`0xf1402673`) by supplying `outer_run.f.HART` to `a2` and advancing the PC to the next instruction (s4; s7 records input `2`). The 4-byte CSR instruction is one guest PC visit in the `pop` bucket, not an observation of native CSR retirement. The value and visit count are annotated in the summary. The adapter adds no substitutes for callees, no device model or physical mapping, and no changes to admission or device state.

## Tests and limits

```sh
python -m unittest discover -p 'test_*.py'
```

The supplied baseline tests use only the standard library and in-memory data. `test_rx_pc_profile_host.py` exercises the adapter with a scripted code-hook double and fake link receipts, including a width mismatch, a wrong category with the same aggregate counts, an unconfirmed return, and rehashed CODE with changed linked text. It does not stand in for the separate canonical host check. Neither the tests nor the canonical host check were run in preparing this proposal.

The declared extents must start at known instruction boundaries and be tiled by instructions; split out inline data if present. The core checks lengths/ownership, not opcode legality or control-flow semantics. A capture must be a lossless prefix; PC spans alone cannot distinguish a dropped interior record from a branch. The live adapter additionally cross-checks the role/width counters, not every possible effect or path. It covers the ordinary 0/1 route, not W24's fallback, other entry points or deeper helper routes outside these extents. Counts do not establish performance, timing, device behavior, or hardware execution.
