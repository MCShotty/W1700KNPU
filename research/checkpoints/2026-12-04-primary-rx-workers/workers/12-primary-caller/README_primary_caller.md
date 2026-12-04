# Native hart-3 primary caller probe

From the proposal directory, run the pure tests with Python 3.10 or newer:

```sh
python3 -m unittest -v test_primary_caller
```

For the native instruction probe use the coordinator environment for the existing
stage-worker probes: Python 3.10+, Unicorn 2 with RV32/RVC, `stage_views` and
`stage_build`, plus the reader/coordinator import paths providing `reader_build`
and `emulation_layout`. For example, from the same environment that resolves the
imports of `bridge_probe.py`:

```sh
python3 primary_caller_probe.py --cache /path/to/checked-loader-cache
# Or omit --cache to use stage_views.inputs()'s temporary checked publication.
```

The cache uses `selected/{CODE,DATA}`, `reader/{CODE,DATA}` and
`consumer/{CODE,DATA}`. All three must match existing checked loader receipts;
`DATA` is the loader publication, not raw input. Only the selected and source-stage
consumer views are emulated. `run(cache=None, limit=1024)` is also importable.
The script prints one JSON record only after both complete observations match;
the two per-view hash pairs are reported separately. The instruction-budget
option is per cut. A missing exit or unobserved return is an error, not a status
returned by firmware. Pure tests and integration runs have not been executed here.

## Evidence boundaries

| Cut | Proves if the checks pass | Not claimed |
| --- | --- | --- |
| Worker entry `e3fc` and outer poll `e4cc` | Through the unchanged manifest-pinned gate site to its detour target, with native live-ins and no link | Gate handler execution, boot, cold admission |
| `e4de` and `e4e4` → `f638` | Real ordinary TX JAL edges for lanes 0 and 1, including the latter prefix's `swsp` of an explicitly seeded prior word | Either TX service body or return |
| `e4ee` → `e514` | Native work-word load/OR/store, two fresh feature-byte reads with equality-to-one conditions, and real `e500`/`e510` primary entries and `C.JR ra` returns on unowned heads | Source-stage consumer execution, occupied primary slots, scheduler/free behavior |

In the third cut the two TX result words enter as `[sp+0x30]` and `a0`; the script
does not simulate a TX return edge. Cases include feature `0`, `2`, `0xff`, and
`1` with both zero and high-bit work. For feature `1`, the traces check one
16-bit cursor read, one 32-bit base read and one ownership byte read per lane
(12-byte slots, 512 slots per ring). The observed normal return is void; an
`a0` sample at the crossing is not a success/error result. The full caller
frame except its work word must survive. Instruction encodings, ABI/register
samples and data accesses are emitted; endpoints are marked as not executed.

Only private stack and empty-ring RAM are added. The feature byte is seeded once
at setup; it is not a readiness/admission input. CODE is RX, DATA and rings are
sealed read-only during the cuts, and the documented gate/READY bytes are guarded
before setup and after the cuts. No device mappings, IRQs, gate-body edits, or
production outputs are used. The already qualified secondary consumer starts on
the other side of the `e514` boundary; here its detour/body are identified, not
requalified. No isolated trace substitutes for cold or physical evidence.
