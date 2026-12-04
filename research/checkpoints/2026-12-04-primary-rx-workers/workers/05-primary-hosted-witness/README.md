# Primary RX hosted regression

Build from these test files and the contract's **unmodified** `primary.c` and
`primary.h`. The candidate is a separate translation unit. Set `primary` to the
directory containing both candidate files, and run from this test directory:

```sh
primary=/path/to/primary-source
cc -std=c11 -O2 -Wall -Wextra -Werror -DRXP_TEST -I"$primary" \
    "$primary/primary.c" primary_test_trace.c test_primary.c -o test_primary
./test_primary
```

The only dependencies are a hosted C11 compiler/libc and the contract pair. No
firmware image or device is needed. The test owns the six accessors and the two
link-time helper doubles, but not `rxp_consume`. The doubles use synthetic
little-endian byte arrays, not host pointers made from numeric addresses.

## Oracle and coverage

- **s1**, `INTERFACES.md:5`: the `RXP_TEST` linkage, nine scheduler words,
  lane 0/1, and distinct early-return, quota and scheduler-call boundaries.
- **s2**, assembly at `a418..a4f8`, `a518..a5a6`, `a5c0..a5f8`: both lanes'
  cursor/ring/stat cells, bit-0 ownership, signed ID test, unsigned halfword
  length, drop counters, exact descriptor release widths and order, 16-bit
  cursor write before the retirement counter, and 512-slot wrap. Owned
  sentinels beyond the 256/one budgets distinguish quota from lack of ownership.
- **s2**, `a528..a58c`, `a5b2..a5be`, `a5da..a5ec`: exact pre-call load order
  and all nine publish arguments (including high halfwords and the metadata
  word). Zero and high-bit nonzero replies select different counters. On
  either return the double replaces the descriptor ID word; the expected
  post-call `LHU` yields `0xf2a5` or `0x8b02`, not the old ID or a sign-extended
  word. **s3**, `0x84004d44`, corroborates the helper's halfword use; the test
  checks the caller's full zero-extended argument and does not model the helper.
- **s4** is precedent for exact hosted transcripts, not evidence for any
  primary addresses or values. Any unlisted access fails, even to mapped
  bytes. The negative controls independently assert wrong width/order/value,
  missing/extra access, and unmapped access; rejected writes leave bytes intact.
  Failures report case, lane, zero-based event index, expected and actual
  width/address/value or helper arguments.

Fixture changes occur only at specified matched events, to distinguish reads
from use of stale flags, stats pointers or IDs. A separate scheduler double
exits via `longjmp` instead of returning. Its test checks the exact prefix and
unchanged retirement state at that boundary, not scheduling or resumption.

This is a source-level host witness derived before inspecting the candidate
pair. It was not compiled or run during preparation. It does not validate the
RV32 ABI or linker placement, real concurrency, loader publication, or hardware.
