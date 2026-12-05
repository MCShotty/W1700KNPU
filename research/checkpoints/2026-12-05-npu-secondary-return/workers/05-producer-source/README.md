# W27 secondary CPU-owned return

`secondary_put.c` is the RV32 bookkeeping translation unit. It uses the
project's existing `w19.h` accessors, with the `gp` copy style from s3:10–16.
Build only this translation unit from the proposal for the C body.

Per s1:3,5, `w27_put_owned(uint32_t)` assumes the ordinary matched acquisition,
a CPU-held low-16 ID below `0x4000`, and a fully allocated, guarded 16,384-slot
secondary table with a free producer slot and no resident copy of the ID
(including held-back residents). No regular-pool or consumer work is included.

The body follows s2:36–55, not the decompiler's read order. Widths in bytes:

1. Read table pointer (4), cursor (2), and total (4) from `gp+0x7e0`,
   `gp+0x7d8`, `gp+0x7e4`, respectively; then read `0x3e901f08` (4).
2. Store the low 16 ID bits (2) at `table+2*cursor`, then the incremented total (4).
3. Only for a nonzero stats pointer, read and update the counter (4/4) at `+0x18`.

The counters increment modulo `2^32`. The result is `(uint16_t)(cursor+1)`,
still `0x4000` at the last slot; the native continuation owns the mask,
cursor store, and release (s2:56–67). No selector or integration is supplied.

`critical.py` parses exact-width little-endian fixture fields and a complete
guarded table span. It returns the pending cursor and ordered access
**expectations**, not observations. Guard bytes are a fixture convention;
residency and CPU ownership come from the caller's fixture metadata.

Run `python3 -m unittest -v test_critical` from this directory. The tests use
only synthetic data and Python's standard library: high raw-ID bits, null
and non-null stats, independent counter rollover, and exact halfword
footprints next to both guards. Neither the code nor tests were run, and
no C build, linked ABI, or target behavior was verified.
