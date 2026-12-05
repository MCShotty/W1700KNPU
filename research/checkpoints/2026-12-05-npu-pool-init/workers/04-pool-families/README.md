# W26 pool-family evidence

This proposal classifies static code and scoped CPU-fixture receipts. It never
executes firmware, follows a redirect, reads a device, or establishes which
path would be selected at runtime.

## What the references support

Cursor pairs below are ordered consumer, producer. Descriptor addresses are
software references in the listings, not resolved hardware endpoints.

| Reference family | Publication and finite index fill | Cursor pair | Listed public functions and descriptors |
|---|---|---|---|
| Regular W25 family | `4e76`, getter `0x12` -> `gp+0x7dc`, `0x7000` halfwords | `0x3e901bb4`, `gp+0x7ec` | `0x84004b96` put: `0x3e901bc4`; `0x84004c16` pop: `0x3e901bb8` (inline synchronization). The native comparison operand is a `u32` load at `gp-0x7e8`. |
| Secondary native reference | `4e76`, getter `0x8a` -> `gp+0x7e0`, `0x4000` halfwords | `0x3e901ba4`, `gp+0x7d8` | `0x84004d0e` put: `0x3e901ba8`; historical `0x84004d80` pop: `0x3e901b9c`. The native listings use the literal `0x4000` for the successor comparison. |
| Separate W20 startup | `w19_id_ring_init`, getter `0x106` -> `0x3e904634`, `0x2000` halfwords | `0x3e903950`, `0x3e901f40` | Source-only; no put/pop or synchronization association established here. |

The common boot entry is `0x84004e76`. It sets up four descriptors, publishes
and index-fills the secondary table first, then the regular table. The separate
`0x7000` zero fill uses the resident scratch pointer at `0x3e90469c` after a
nonzero wait; getter `0x1d` publishes into `0x3e901bc0`. Neither is a third
index-filled pool. The independent native `0x84004e1c` reinitializer uses the
already-published secondary slot only: acquire put then pop, index-fill
`0x4000`, clear that pair of cursors, release put then tail-release pop.
These facts come from s1–s8; they are not directions to run the reinitializer.

The s9 `0x4000` figure is from a healthy, pre-owned put fixture, not a slot or
family identifier. `classify_receipt` validates the eight-case projection;
its hash fields are opaque tokens. It reports `fixture_only` absent an explicit
original regular put/pop binding for that same fixture and quarantines a
redirected path or binding. It does not replay or authenticate a trace. The
s16 nonphysical boot-effects record describes observed fixture stores; its
counts are not configuration or capacity. This adapter does not replay s16.

## Secondary pop in the inspected images

s15 (`SECONDARY_HOOKS.json`) records two inherited spans. Its manifest digest
agrees with the pinned build projection (s10:33; s11:80,97–101).

| PC | Native bytes | Replacement bytes | No-link destination |
|---|---|---|---|
| `0x84004d80` | `411117d58fba` | `6fb057550100` | `0x84080ad4` (`jal x0`, then `c.nop`) |
| `0x84004d92` | `97d68fba` | `6f10ed49` | `0x840d6230` (`jal x0`) |

`actual_families.py` requires **both** replacements in each supplied, pinned
image, checks the no-link words against the fixed destinations, and compares
every other byte in `[0x84004d80, 0x84004e1c)` against s7. Neither a native body
nor a one-span match passes this check. The report marks `secondary_pop` as
`redirected` with path `selected_redirect` and disposition `quarantined`. Its
native table, cursors, descriptor and wrap operand appear only in
`secondary_pop.native_reference`. `secondary.pop` is not a parent listing match
or a verified family operation. No destination body is read for this check.

The W25-to-W26 CODE check is separate: the only permitted differences are the
four W26 SH hooks and the pinned service sections in the reserved window
(s1:7, s10–s11). The regular put status still distinguishes exact native listing
match from quarantined, carried W25 bytes. `w26_family_anchors.S` records the
static W26 SH sites and rejoins; no assembly is needed for the tests.

## Use and tests

- `w26_families.py` is the bounded, no-I/O core. Use `classify_site` / `join_code`
  for normalized observations (entry, anchor, slot, cursor(s), synchronization,
  getter and fill/comparison operands), `classify_claim` for typed claims, and
  `classify_receipt` for s9-shaped fixture records. A supplied `original` tag is
  not proof of provenance. Selected redirects do not contribute original facts.
- `actual_families.verify_images` is the read-only adapter for the two fixed
  W25/W26 CODE pins. `actual_inputs()` uses explicit local `W26_PARENT_CODE` and
  `W26_CHILD_CODE` paths. If `W26_HERE` (checkpoint directory) or `W26_ROOT`
  (checkout root) is set, it checks `PAIR.json` and `SECONDARY_HOOKS.json`
  against the embedded projections; otherwise it uses the embedded pins.
  If an existing s11 `selected` export is also supplied via `W26_SELECTED_CODE`,
  the adapter checks that additional CODE against the separate s10:196–199
  pin and checks its secondary-pop spans and remainder. This export label is
  not evidence of natural selection and is never a substitute for either build.
- Baseline: `python -m unittest discover -v` from the flat proposal directory.
  Only the standard library and local proposal sources are needed. Coverage
  includes transposed `0x4000`/`0x7000` roles, unsupported runtime claims, and
  missing or altered inherited spans and changes elsewhere in the pop body.
  Actual-CODE tests are opt-in with `W26_ACTUAL=1` and the approved local paths
  already set; for only the regression module use `python -m unittest -v test_redirected_pop`.

None of these joins establishes runtime capacity, live configuration, pointee
aliases, or the existence or absence of a physical ring. No live reset,
failed-lock path, forced grant, or hardware mapping is part of the work.
