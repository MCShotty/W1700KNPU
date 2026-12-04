# Allocator binding verifier: 5200 / 4ff8

Run `python3 -B allocator_binding.py < projected.json`. This defaults to **selected**; `--selection retail` is an explicit, separate offline comparison policy, not recovery from a mismatch. Run the proposed tests with `python3 -B -m unittest -v test_allocator_binding`. The CLI reads only bounded JSON from stdin and writes a JSON report to stdout. Exit codes: **0** expected public `a0` verified; **1** unknown or a recognized bounded stop; **2** rejected trace. Tests have not been run.

To try a synthetic fixture (the test helper just builds JSON):

```sh
python3 -B -c 'import json; from test_allocator_binding import dynamic; print(json.dumps(dynamic(1, 1, 0x3e800020, 0x3e800020)))' \
  | python3 -B allocator_binding.py --demo dynamic-low
```

## Capture contract

One invocation per `{"schema":"allocator-binding/v1","events":[...]}` object. `op` selects an event; numeric fields are JSON uint32 **integers**. The schema rejects duplicate JSON keys, unknown events or fields, and events after the terminal marker. A well-formed prefix is not a return. Budgets are 64 KiB, eight events, and 256 records per reference table/cache; these are tool limits, not hardware limits.

| Order / event | Remaining fields and meaning |
|---|---|
| `entry` (first) | `pc=0x84005200`, `symbol`, `ra`, `a0` (ID). `symbol` is the capture's site owner: `npu_emulation_allocator_startup_dispatch` for selected, `FUN_ram_84005200` for retail. These cannot be mixed. This binds the public site, not a conjectured link address of any out-of-line body. |
| `resume` (native paths only) | `pc=0x84005204`, unchanged `ra`/`a0`, `a4=0x80`. In the selected lane this is only the internal unrelated-caller continuation of s5. Neither `5204` nor `4ff8` is an accepted entry. |
| `fallback`, then `fallback-return` | `pc=0x84004ff8`, `ra=0x8400521c`, `a0` (unchanged ID), `a1` (selector); then `pc=0x8400521c`, `a0` (raw nested result). |
| `fixed` (instead of fallback) | `pc=0x84005234` (low) or `0x84005272` (high). |
| `tail` (checked startup or callback, instead of native path) | `symbol` is `npu_emulation_startup_allocate` or `npu_emulation_callback_allocate` as dictated by s5; unchanged `ra` and `a0`, and `a1=ra`. |
| `core-result` (startup) | `symbol=npu_allocator_allocate`, `a0` status, `a1` pointer. Required for a startup return in this projection, not for a prefix or stop. |
| terminal `return` or startup `stop` | `return` has `pc` equal to the outer `ra` and `a0` observed on return. `stop` has `symbol` (`npu_emulation_allocator_startup_hold` or `npu_emulation_idle_irq_window` only). Stop means the capture ended there, not that future return is impossible. |

This is a reduced observation contract, not a full instruction trace reader. The capture must establish the actual origin of the markers/registers, preserve contradictory allocator events, and associate the outer return with the invocation. There is no request-side pointer, entry `a1`, expected-pointer field, or host result operation. Observation alone cannot certify its own pointer: the native snapshot or checked fixture must come from trusted policy **independent of the trace**. The CLI only uses built-in, explicitly synthetic `--demo` references. Library users can choose independent synthetic references with `verify(..., reference=...)`; do not construct them from candidate return registers or untrusted trace fields. A fabricated capture cannot be detected in general by an offline verifier.

## Known and unknown

- **Retail and selected native passthrough** (s3:47–91, s4:94–247, s5:23–25, s6:272–288): signed `a0 <= 0x80` (including high-bit IDs) goes to fallback selector **1** / dynamic-low `0x8401cfc8`; `0x81..0xff` uses **0** / dynamic-high `0x8401b224`. The selector is the argument for the pointer slot at `0x8401b1f0 + 8*a1`, not an input pointer. Positive `0x100..0x180` and `0x181..0x7fffffff` scan fixed-low `0x8401cf70` and fixed-high `0x8401b20c` respectively, using eight-byte rows, `lhu` keys, a `0xffff` terminator, and the word at `+4` on a hit. Fixed-high uses the immediate `0x181` for its first key. Selected passthrough **remains selected** in the report.
- **Native pointer prediction:** `NativeSnapshot` supplies a table role/base, decoded rows, and (for 4ff8) pre-call offset and ordered cache. The capacity condition is `offset >= 0x78000 AND count >= 100`, before reuse. Otherwise, check full `a0` against cached halfwords, then definitions. A new pointer starts at `0x3e800000 + offset` with the observed rounding (flag 1 to 16, flag 0 to 32, neither otherwise). For nonzero offsets the test is on the aligned **start**, through `0x3e877ffe`, not the end of the allocation. A miss is zero; raw fallback failure `0x3e878000` becomes zero **only** at 5200's fallback return. Without independent material, in-range IDs generally have no exact pointer expectation. On completed native paths the key width and sentinel still prove public NULL for fixed IDs at or above `0xffff`, and for high-bit fallback IDs (raw miss or capacity). This is not a metadata mutation, locking, diagnostic, or concurrency model.
- **Checked startup** (s5:11–22,26–28; s6:91–115,125–128,245–258,315–354,429–431): those eight RAs select this lane independently of ID. The existing tests identify `0x84005a34` as a control-word caller and `0x81` as the hart7 bridge oracle ID; they do not pair that bridge ID with an exact RA in this catalogue. The six seed IDs `89, 8a, 12, 1d, 84, 85` (hex) and capacity target `1` are case evidence, not the complete ordered `COLD_TYPES`/caller binding. `0x80` is used in a wrong-type test, not as proof of a supported role. A successful projected startup return must pass the checked result's pointer (`a1` on OK, not status in `a0`) back in `a0`. That handoff is not an absolute allocation oracle. `CheckedOK` pins an explicit synthetic RA/ID/role and expected SRAM offset for the success case; it does not substitute the retail allocator for the checked core. Exact real pointers, full eligibility/lifetime policy, and no-return behavior outside the captured window are unresolved.
- **Checked callback** (s5:7–10,29–31): `0x8400a3ae` and `0x8400a39a` select the callback lane. No supported-ID matrix or result oracle for that lane is supplied. A matching callback tail can be classified, but its returned pointer is not certified by this tool.
- **Scope** (s1:3,7; s7:125–148,149–294): the reset record reaches a closed gate boundary and contains no allocator invocation. It supplies no selected return witness, real table values, or physical proof. This proposal does not launch an emulator or firmware, contact hardware, replace gates, or change the production selection.
