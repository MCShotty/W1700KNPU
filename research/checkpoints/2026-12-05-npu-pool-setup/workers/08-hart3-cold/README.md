# Hart 3 execution evidence

`hart3.py` reads local JSON and prints a classification. It does not collect a trace,
run firmware, interact with a device, or change target state. Python 3.8+; standard
library only.

```sh
python3 -B -m unittest -v
python3 -B hart3.py history "$W27_HERE"             # native BOOT.json + CALLERS.json
python3 -B hart3.py trace capture.json layout.json  # normalized existing evidence
```

## What W27 establishes

| Evidence | Supported reading |
| --- | --- |
| s2 lines 9–22, 92–105; s4 lines 20–38 | Each cohort records a hart 3 entry hook at `0x8400e3fc` with `ra=0x84000a6c`. Hart 5's hit at `0x8400cb0e` is separate. These are code-hook observations, not incoming instruction or retirement records. |
| s3 lines 134–140 | The listed producer edge owned by `0x8400e3fc` is `0x8400e680 -> 0x84004d0e` (`JAL x1`, link `0x8400e684` by decode). A listing is not a call observation. |
| s2 lines 49–85, 132–168, 177–213; s4 lines 16–19, 38 | All 19 listed producer-site counters and all four public marker counters are zero across harts in **each** recorded cold cohort. The zeros apply to this exact watch set and these two resets. |

`history` checks the `CALLERS.json` byte hash referenced by s2, the image IDs,
first-hit tuples and complete watch set and counters in both cohorts. Use the
original JSON bytes, not reformatted files. It reports unknown incoming call,
own instructions and child calls (`null`), and `return_status: unproven`.
Aggregate park samples do not locate this activation. The isolated prefix arrivals
in s3 are not cold executions. As required by s1 line 9, none of these results
establish interior dispatch, original-caller resumption, or registration.

## Normalized retirement evidence

The catalogue does not contain this trace or a complete function layout. For the
`trace` command, use only already available trusted, passive CPU-only evidence
from unmodified startup. Never convert entry hooks into retirements or fill in
missing rows. Both inputs are JSON objects; numbers are JSON integers; `word`
is the 2- or 4-byte encoding in memory order as lower-case hex.

* Capture keys: `schema` (`hart3-retire/v1`), `capture_id` (1–64 letters/digits
  or `_.-`), `code_sha256` (64 lower-case hex digits), `xlen` (32 or 64),
  `physical: false`, `observer_writes: false`, `retired`, and `snapshot`.
* `retired` rows: `hart` (0–7), `seq` (per-hart retirement ordinal), `pc`, `ra`
  (before), `word`, `next_pc`, `next_ra` (observed post-state), and `rs1` only when
  needed. For a checked indirect call with a base other than x0 or x1, `rs1` must
  be `[register_number, observed_pre_value]`. The first hart 3 row must be the
  incoming call; no gaps or reordered hart 3 rows, including at the snapshot.
  Interleaved harts cannot supply a boundary or a call for hart 3.
* `snapshot`: `capture_id`, `hart` (3), `seq` (next ordinal), `pc`, `ra`, sampled
  at the final boundary. A snapshot PC is not itself a retired instruction.
* Layout keys: `schema` (`hart3-layout/v1`), `code_sha256` (matching the capture),
  `spans` (sorted nonoverlapping `[entry, end_exclusive]` function ranges in the
  checkpoint CODE address window). Supply independently established ownership
  for the caller, root and witnessed helpers. Do not guess an extent from e3fc
  and e680 or derive it from the rows under test.

The checker decodes the incoming link-writing instruction and corroborates both
its target and installed link (`0x84000a6c`) against the same hart's next boundary.
It reports ordered root `own_pcs` and **observed direct** `child_calls`, with
nested frames tracked to avoid attributing their execution or returns to the
root. A call whose arrival is the snapshot has zero retired child instructions
so far. `listed_producer_edge` is a separate W27 reference; it is matched only
by an observed root call with the same site, encoding and target. That comparison
does not combine the new window with the historical counters.

| `return_status` | Meaning |
| --- | --- |
| `pending-at-snapshot` | A verified frame is still open at the joined snapshot; `active_frames` identifies root vs helper. This does not predict future return. |
| `returned-to-link-only` | A native return closed the root frame to the incoming link; the snapshot is there but no caller instruction has retired in the window. |
| `returned-and-resumed` | The root's native return is followed by a checked, consecutive hart 3 retirement at the original link. Later rows only join the boundary chain to the snapshot. |

Malformed, incomplete, or unsupported evidence is rejected (CLI status 2, no
classification). The proof supports bounded RISC-V integer/compressed control
flow, x1 link calls and canonical `jalr x0,0(x1)` / `c.jr x1` returns. It does not
follow inter-function tail jumps, exception paths or unscoped helpers. Limits:
8 MiB per JSON file, 32,768 rows, 128 spans, 32 active frames. It checks consistency,
not capture authenticity, arbitrary instruction semantics or branch predicates;
it cannot detect an entirely self-consistent forged trace and layout. Registration
claims are not a supported input or inference, even for a verified child call.

`test_hart3.py` uses synthetic windows and a native-shape archive fixture (a
fixture-only digest pin). It covers false resumes, wrong-frame returns, cross-hart
joins and calls, unsupported assertions, and incomplete or altered watch evidence.
The tests and actual-input commands have not been executed for this proposal.
