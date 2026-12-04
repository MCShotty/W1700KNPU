# Offline TX7 return / table-reinit differential

`return_reset_diff.py` separates the effects oracle from the RV32 Unicorn runner. The runner maps only SHA-256-verified, unchanged TX7 flat CODE at `0x84000000` and starts at `0x84004b96` or `0x84004e1c`. It accepts the selected TX7 pin from s1, not other CODE versions, a flash container, or an ELF. The flat mapping follows the CODE-offset convention in s7 and the native addresses in s2/s3. There is no substitute instruction body if the file is missing or the pin fails.

### Reproduction commands

Python 3.9+ for the oracle/test module; Unicorn 2 with RV32 support for the native tests. `W22_TX7`, if configured locally, names the existing raw CODE file. Nothing from it is emitted or uploaded.

```sh
python3 -m unittest -v test_return_reset_diff.OracleTests
W22_REQUIRE_RAW=1 python3 -m unittest -v test_return_reset_diff.PinnedRawTests
```

The second command errors if `W22_TX7` is unset, unreadable or not pinned. Without `W22_REQUIRE_RAW=1`, ordinary discovery clearly skips the native class when the path is absent. A skip is **not** native verification. These are runnable test proposals; no execution result is reported here.

### What the cases assert

- **4b96** (s2, corroborated by s6): eight native trials pair clean/dirty upper `a0` halves with the same in-range ID, mid-ring / last-slot producer positions, and absent / present stats. Check the old-slot `sh`, word count increment, producer halfword advance (`37 -> 38`) or equality wrap (`127 -> 0` at limit 128), unchanged consumer, and conditional word access at context `+0x4c`. The ID is outside the seeded ring IDs and the ring has spare space.
- **4e1c** (s3, s6): a fresh, pre-use fixture with a permuted ID table and no outstanding ownership, not a reset following an ID return. Both calls precede the pointer read. Check every ordered halfword store in `[table, table + 0x8000)`, both halfword clears, and adjacent bytes and guards. With `A = 0x3e901ba8`, `B = 0x3e901b9c`, expect `acquire(A), acquire(B), ... release(A), release(B)`—not LIFO.
- For both, compare ordered address/width/value traces plus full data-region snapshots. Trace entries for the helpers are `(call, target PC, a0 descriptor address, ra continuation)` captured on actual transfers, including the tail link to the caller. The runner checks restored SP/GP/TP and callee-saved registers; private stack accesses are not payload effects.

### Boundary, not grant

The hook stops **before** the first instruction of `64b4`/`651c`. It resumes from the captured link with an abstract completed-call return. This bounds the comparison to the native **bodies**: no helper code runs, no port is mapped, and no MMIO status, pending read, grant or release effectiveness is modeled. s4/s5 describe CPU-side operations in those helpers; neither a boundary call nor this scripted completion proves arbitration, exclusive ownership, or safe physical retirement. No live device, gate, IRQ/READY, or outstanding ownership is touched.
