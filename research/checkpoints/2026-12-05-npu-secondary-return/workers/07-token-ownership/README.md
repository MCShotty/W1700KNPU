# W27 secondary-return inventory oracle

`inventory.py` checks the final values for one ordinary CPU-owned return. Run the synthetic standard-library tests from this directory:

```sh
python3 -m unittest -v test_inventory
```

## Fixture contract

`Snapshot.words` is `LEFT_GUARD + table + RIGHT_GUARD`, where `table` is a tuple of exactly 16,384 unsigned halfwords. For producer `p` and consumer `c`, let `n = ((p - c) % 16384) or 16384`. The first `n - 1` slots from `c`, in circular order, are readable. Slot `(p - 1) % 16384` is the held-back resident. Other slot contents are stale words, not ownership claims. Equal cursors mean full; empty-readable still has one resident.

Supply `cpu_held` as an explicit tuple so duplicates cannot be silently collapsed, and `outstanding_device=()`. The resident and CPU-held IDs must partition `0..0x3fff` without overlap. `inventory(snapshot)` checks that partition; `validate_fixture(snapshot, id)` additionally requires room and a raw CPU-held ID without truncation. Any declared outstanding-device ID rejects the whole fixture.

`predict_return(snapshot, id)` validates first, then returns the old slot, pre-wrap cursor, and expected post-snapshot. The old held-back ID becomes readable and the returned ID becomes held-back. `verify_return(before, id, after)` checks the old slot value, both untouched slices including canaries, cursors, inventory, and counters. An old slot already containing the same stale bits is allowed. Tests cross last/penultimate producer with empty-readable/one-free-slot layouts and challenge the checker with unrelated changes.

## Evidence and limits

- **Observed:** s1:3,5,9 define the guarded secondary table, CPU-owned/room restriction, resident holdback, pre-mask cursor, total, and optional `+0x18` statistic. s2:3,5 describe the index-filled 16,384-slot secondary table with both cursors cleared. s3:41–49,105–118,211–217 show the holdback and last-room convention for the distinct W25 regular ring.
- **Inferred fixture convention:** the circular partition above, including equal cursors encoding full. Counters here are modulo-2³² final values (`stat=None` means absent). These synthetic snapshots do not establish native access order, an actual store, or live ownership. Nothing is passed to an external engine; there is no native, device, or event path. Tests are staged, not run.
