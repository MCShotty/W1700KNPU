# L2 leaf provenance

The ABI and I/O declarations come from `s1:5–7` and `s2:4–18,24`. The format and name roles are visible in `s3:7`; `s3:16–21` gives their actual RV32 addresses: `a0 = 0x8400d1aa + 0xf000 + 0x59a = 0x8401c744` (format), `a1 = 0x8400d1a2 + 0xf000 - 0x266 = 0x8401bf3c` (name). No string data is copied.

After the diagnostic at `0x840048f4`, `s3:23–30` shows one `sw` of `1` at `0x1ec0f000 + 0x200`, then the tail jump to `0x840103aa` with `(0x3e880000, 0, 0x40000)`. On those inputs, `s4:55–71` takes the aligned zero-fill path with no remainder, clears `[0x3e880000, 0x3e8c0000)`, and advances `a4` without changing `a0`. The inferred native result is `0x3e880000`; the C leaf returns the actual helper result.

## Hosted check (not run here)

From the proposal directory, substitute your checkout path for `/path/to/checkout` and use the unmodified shared header:

```sh
cc -std=c11 -O2 -DW18_HOSTED -Wall -Wextra -Werror \
  -I/path/to/checkout/research/checkpoints/2026-12-05-cold-init-leaves \
  l2_init.c test_l2.c -o test_l2
./test_l2
```

Expected: `test_l2: OK`. Each run requires diagnostic → word write → clear in the actual callbacks, rejects extra or wrong-width I/O, and checks the return, the mock clear window, its guards, and caller canaries. The alternate result is a stub-only probe, not a claim about native behavior. The test does not run firmware or verify RV32 stack/register preservation; those are separate target checks (`s1:3,11`).
