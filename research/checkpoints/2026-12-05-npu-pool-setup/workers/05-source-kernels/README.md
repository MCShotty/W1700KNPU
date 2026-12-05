# W28 setup stores: source proposal and offline oracle

`setup_proposal.c` implements the four store-only routines (`w28_descriptors`,
`w28_pointer`, `w28_clear_small`, `w28_finish`). It uses ordered, separately
sequenced volatile `uint32_t` / `uint16_t` assignments when built freestanding.
The address arguments are 32-bit, and pointer values are opaque bits: the
routines neither read nor dereference those values. The caller must already have
healthy idle SRAM and supply aligned, valid cells. This is source for review,
not a selected firmware image, patch, adapter, or startup entry point.

## Reference and checks

The oracle projects just the setup stores from the native listings. Fixed
suffixes below have prefix `0x3e901`; `v` denotes the value supplied for that site.

| Site | Stores, in order | Evidence |
| --- | --- | --- |
| `stand` | u32: `b9c=28, ba0=0, ba8=29, bac=0, bb8=19, bbc=0, bc4=20, bc8=0` | s2:25–39 |
| `boot` | Same eight u32 stores, at the separate cold site | s3:59–79 |
| `small_ptr` | u32 `gp+0x7e0=v` | s3:82 |
| `small_clear` | u16 `ba4=0`, then u16 `gp+0x7d8=0` | s3:91–92 |
| `regular_ptr` | u32 `gp+0x7dc=v` | s3:94 |
| `finish` | u32 `bc0=v`, then u16 `bb4=0`, then u16 `gp+0x7ec=0` | s3:119–122 |

`cold` checks the five sites from `boot` through `finish` in that order (15
stores). The report distinguishes five field classes: descriptor ID, descriptor
zero word, pointer word (fixed or relative), fixed cursor, and gp-relative cursor.
`s1:5–7` corroborates the split, argument roles and store scope. `s4:4–19`
informs the hosted sink pattern; the proposal has no dependency on that header.
The Python reference is specified separately from the C and from the test fixtures.

Every site must supply the exact ordered `(address, width in bytes, value)`
trace, even for writes that changed nothing. The oracle builds an expected
little-endian post-image from the preceding image and checks **every byte** in
both windows, including the high halves next to all four cursor halfwords,
interior gaps, and fields belonging to other sites. It reports all written fields
with their observed before/after values, the subset of field addresses actually
changed, and per-site and net changed bytes as `[address, old_byte, new_byte]`.
An idempotent or reverted extra store cannot be ruled out from dumps alone; the
trace is required and must be complete for the scope of each site.

## Running locally

Baseline (Python 3.9+, standard library only; no compiler needed):

```sh
python3 -m unittest -v
```

Optional hosted C differential check on a host with a C compiler and shared
library support (Linux example). The `W28_HOSTED` build substitutes an ordered
callback for each raw store; the callback writes only into private Python
buffers. Pass only a trusted local build of this source, not a firmware image
or an untrusted library. The sink is single-threaded.

```sh
cc -std=c11 -Wall -Wextra -Werror -DW28_HOSTED -fPIC -shared setup_proposal.c -o libsetup_proposal.so
W28_HOSTED_LIB=./libsetup_proposal.so python3 -m unittest -v
python3 kernels.py case.json --hosted-lib ./libsetup_proposal.so
```

For example, create input for the last command with arbitrary nonzero neighbors:

```sh
python3 - <<'PY' > case.json
import json
print(json.dumps(dict(mode="cold", gp=0x10002000,
                      values=[0, 0x89abcdef, 0xffffffff],
                      before=dict(fixed=bytes(range(56)).hex(),
                                  relative=bytes(range(28, 56)).hex()))))
PY
```

### Local capture input (no C compiler or library)

Use `python3 kernels.py capture.json` with the same case keys plus `stages`.
JSON uses integer numbers, not hex address strings. `gp` must be word aligned,
and the two windows must be disjoint and not wrap the 32-bit address space.
`before` and every `after` have `fixed` and `relative` hex strings in ascending
address order: exactly 56 bytes for `[0x3e901b98, 0x3e901bd0)` and 28 bytes for
`[gp+0x7d4, gp+0x7f0)`. Bytes need not be zero or match any sentinel. The
standalone check also takes a relative window so it can verify no changes there.

* `mode` is `cold` or any single site named above. `values` supplies `[small,
  regular, final]` for `cold`, one u32 for `small_ptr`, `regular_ptr`, or `finish`,
  and `[]` otherwise. These are input values, not simulated getter calls.
* `stages` is an ordered array of `{ "site": name, "writes": [[address, width,
  value], ...], "after": image }` objects. Include all stores from the checked
  site, regardless of value changes, and independently observed post-images.
  Values in `writes` are the stored bits (zero-extended for a halfword).
* A `cold` capture assumes no other writer alters the supplied windows between
  sampled sites. Use a single-site case with its own `before` where a chained
  pre-image would be inappropriate. Do not include getters, fills, waits or
  stack stores as setup events.

The CLI reads only the named local case (up to 64 KiB). On a match it prints the
report and exits zero; a malformed case or disagreement exits nonzero. The same
check is importable as `verify(Case(...), observations)`.

## Limits

The intended equivalence is limited to ordered stores in aligned, disjoint,
healthy SRAM; the evidence is a listing, not a run of this proposal. The hosted
check does not test target compiler lowering, bus ordering, complete native
chronology, the ABI/register state at native rejoins, or firmware selection.
No firmware, protected data, device state, or hardware access is needed. No
build, test run, or deployment is claimed here.
