# W27 secondary-return data oracle

`ordered.py` is standalone Python 3 (standard library only):

- `predict_return(before, gp, held_id, *, resident_slots, protected=())`
  returns `(effects, after)` from the input snapshot alone.
- `verify_return(before, gp, held_id, record, *, resident_slots, protected=(), observed_after=None)`
  returns the detached `after` only after an exact record match (and, if
  supplied, a whole-image match to `observed_after`). A mismatch raises
  `ValueError`. No input is changed and no successor is published on rejection.

A snapshot maps unsigned RV32 addresses to integer bytes. Use little-endian,
non-aliasing fixture fields and include all 32,768 table bytes and at least
one adjacent canary byte per side. Declare spans `(address, byte_count)` for
captured siblings and any extra guards in `protected`. The caller supplies
an already valid CPU-held ID below `0x4000` and **all** resident slot indices,
including held-back slots; the oracle does not infer residency from stale
free-slot bytes. The cursor slot must be free and the ID not resident.

Record rows are `('load' or 'store', address, byte_width, unsigned_value)`.
In s2:37–63 the ordered data effects are table pointer, cursor, total and
statistics-pointer loads; slot and total stores; then a statistics word
load/store at pointer `+0x18` only if nonnull; finally the cursor store.
The counters wrap at 32 bits and the cursor wraps from `0x3fff` to zero.
This is the ordinary secondary path in s1:3,5, not the regular return in s3.
Whole-image verification checks even unaccessed bytes and missing/extra
addresses. It verifies only the supplied capture, not real ownership,
locks, stack traffic, the selector, or physical behavior.

Run from this directory: `python3 -m unittest -v test_ordered`.
The tests use synthetic fixtures only; the shuffled control keeps the same
writes and the widened load returns the same integer. They are not target
observations. The suite was supplied but not executed here.
