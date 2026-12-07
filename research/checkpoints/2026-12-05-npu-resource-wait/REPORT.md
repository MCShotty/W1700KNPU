# W31: cold resource wait and the public provider return

This draft records the experimental W31 pair and the ordinary emulated Linux
session through its public return. W30 and all earlier checkpoints are already
in the base branch. The shipping selection and production source lock are
unchanged.

## Checked pair

The [pair build](PAIR.json) replaces two four-byte decisions in W28's cold
builder with branches through a shared adapter to a fixed, read-only TXcheck
declaration. The [independent assembly](SOURCE.json) reproduces both original
fragments, and the other 204 builder bytes are unchanged. There are 54 actual
CODE byte differences. The original delay call and both continuations are
preserved. The [linked analysis](LINKED.json) and [isolated cases](CASES.json)
cover the two decisions and both outcomes without using the stored word as a
pointer.

The [checked Linux loader](LOADER.json) accepted three matching pairs and
refused five bad pairings before copying. Its [48 buffer observations](LOADER_OBS.json)
are separate from the emulation. [Ordering](ORDERING.json) confirms both
selected RX fences and the ownership publication sequence are retained.
[Production checks](PRODUCTION.json) use the unchanged shipping selection.

## Observed execution

The [together](TOGETHER.json) and [staggered](STAGGERED.json) schedules each
compare W30 and W31. The paired PCI fixture kept the same provider object,
owner and boot generation within each run. The compiled Linux provider
issued the six ordinary SETs as well as DISCOVER, BIND, STOP and STATUS, and
returned zero to its actual mt76 caller. The together run saw a STATUS park
mask of 255. The staggered run saw masks of 1, 15 and 255 as each hart wrote
its own park word. The observer stopped before the next mt76 instruction:
endpoint entry did not execute, and the primary PCI probe did not return.

The builder read TXcheck as zero, took the original delay, then read the
value published by the ordinary setter before beginning the clear. The
observed TXpkt uses were an availability read and 2,048 individual reads
between ID return and the corresponding descriptor store. Both schedules
recorded 65,536 ordered L2 clear words and 8,192 descriptor events. The
ordinary setters wrote the packet and BA declarations, but the CPU did not
read either through the measured return. The [static inventory](INVENTORY.json)
does not establish execution beyond that boundary.

## Review Status

All twelve offline worker roles (`01` through `12`) are now qualified inside the
read-only networkless `bwrap` sandbox with **155 total tests and 0 skips**
([QUALIFIED.json](QUALIFIED.json), [CHECKS.json](CHECKS.json)) and covered by
the portable regression suite `tests/test_npu_resource_wait.py`. Roles `02`,
`03`, `10`, and `11` passed from the earlier checked-in adapters; role `01`
had its canonical/independent ELF argument order corrected in `actual.py` to
match `LOCAL.md` and `image_contract.py`; and roles `04`–`09` and `12` have
locally authored, fail-closed `actual.py` + `test_actual.py` adapters executed
directly against the freshly replayed `TOGETHER.json`, `STAGGERED.json`,
`W31_HOST_ELFS`, `W31_*_REGISTERS`, and `W31_*_OBSERVATIONS` captures (distinct
from the earlier direct-API proposal receipts). Raw captures, binaries and
private API receipts remain outside git.

All W31 receipts (`PAIR.json`, `SOURCE.json`, `ORDERING.json`, `INVENTORY.json`,
`PRODUCTION.json`, `LOADER.json`, `LOADER_OBS.json`, `CASES.json`,
`TOGETHER.json`, `STAGGERED.json`) were freshly re-verified end-to-end on
2026-12-07 against the pinned host modules and checked loader. The optional
untracked `guest_control.py` draft was left outside the W31 qualification set.

Reproduction uses the same pinned local inputs as [W30](../2026-12-05-npu-bootstrap-scalars/REPORT.md).
Run `wait_pair.py --export` to rebuild and retain the pair locally,
`wait_evidence.py` with the named checks for the matching receipts,
`decision_cases.py` for the isolated decisions, and `session_run.py` and
`staggered_session.py` for the two schedules. The linked-analysis check
requires its local Ghidra bundle.

This is CPU-side emulation with modeled kernel services and no board I/O.
It does not qualify endpoint registration, natural hardware admission, a
physical IRQ, device ownership or retirement, a deployable FIT or client
traffic. Nothing was flashed.
