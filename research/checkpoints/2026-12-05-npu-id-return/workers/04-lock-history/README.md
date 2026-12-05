# W25 public ID-put lock-history certificate

`w25_lock.certify` checks the role-labelled history of **one** public ID put from an ordinary caller. It uses only the Python standard library and does not import the observation producer.

```python
from w25_lock import certify

certificate = certify(events, hart=7, descriptor="id-lock", stats_enabled=False)
```

`events` can be a decoded JSON array. The caller supplies the expected uint32 `hart`, opaque `descriptor` symbol, and statistics policy. Every event has `kind` and `hart` plus **exactly** the fields below. Widths are in bytes; words and `a0` are unsigned integers, not strings or booleans. Continuations are nonempty symbols; the four linked calls use distinct symbols. Returns must match the top frame. The tail replaces the put frame with a release frame that inherits the put's caller and continuation.

| `kind` in order | Other fields (let `h = hart`, `d = descriptor`, `o = (h & 255) << 8`) |
| --- | --- |
| `call` | `src="caller", dst="put", continuation=k0` |
| `call` | `src="put", dst="acquire", continuation=k1, descriptor=d` |
| `call` | `src="acquire", dst="hart_id", continuation=k2` |
| `return` | `src="hart_id", dst="acquire", continuation=k2, a0=h` |
| `request_store` | `role="acquire", descriptor=d, width=4, word=o \| 0x40` |
| `status_attempt` | `role="acquire", descriptor=d, width=4` (no word) |
| `status_retired` | `role="acquire", descriptor=d, width=4, word=w` |
| `return` | `src="acquire", dst="put", continuation=k1, a0=0` |
| `bookkeeping` | `role="put", target="table_slot", width=2` |
| `bookkeeping` | `role="put", target="put_total", width=4` |
| `bookkeeping` | `role="put", target="producer_cursor", width=2` |
| `bookkeeping` (only if stats enabled) | `role="put", target="stat_counter", width=4` |
| `tail` | `src="put", dst="release", continuation=k0, descriptor=d` |
| `call` | `src="release", dst="hart_id", continuation=k3` |
| `return` | `src="hart_id", dst="release", continuation=k3, a0=h` |
| `release_store` | `role="release", descriptor=d, width=4, word=o` |
| `return` | `src="release", dst="caller", continuation=k0, a0=0` |

**Endpoints.** The table is the `returned` outcome. For `pending`, replace `status_retired` and everything after it with `pending_stop`, which has only `role="acquire", descriptor=d` in addition to `kind` and `hart`. This records a stop at load entry before any status value was read. The put and acquire frames remain open. Duplicates, swapped identities, wrong ordering, and any event after either endpoint raise `TraceError` with a zero-based event index. By default, a clean truncation is also an error. With `allow_prefix=True` it yields `outcome="prefix"` and only the milestones actually present. EOF after the attempt does not imply a pending stop; EOF after the release store does not imply a caller return.

**Milestones.** An attempt is arrival at the load, not a read callback or a reply. `status_retired` requires evidence of load completion from the producer, not merely a callback or a configured status. Its word must be uint32 with bit 16 set and bits 15:8 equal to the **full** executing hart ID. A matching retired status does not imply a returning acquire. The zero-result acquire return, ordered bookkeeping, release's own hart-ID call and return, CPU release store, and original caller return are separate observations.

## Checked offline observations

`actual_lock_history.actual_inputs()` returns a JSON-serializable report. It uses `return_pair.views()` through `return_run` to verify the local loader publication, then feeds the observations returned by unmodified `return_run.compare` to the independent certificate. It runs only the existing `empty` and `middle` public-put cases (stats absent and present) for harts 0 and 7, on both parent and child. The same cases are run separately with the runner's `stop="status"`. This checks eight normal and eight stopped image histories. No status is supplied at the stop, and the adapter does not inject a reply, select a failed route, or change the fixtures. Hart 0 uses the CSR instruction in the emulator; for hart 7 only `mhartid` is modeled by the existing runner.

The projection uses three observation streams, not `Oracle` output or a trace reconstructed from a receipt:

- **Control:** `pcs` and `[phase, pc, ra, sp, a0]` marks locate linked entry, resume, tail, and caller boundaries. The helper calls require the observed call-site → leaf → leaf `ret` → correct continuation sequences, checked against native instruction encodings. The runner checks `a0` at the leaf's `ret` entry; it does not export a separate leaf register snapshot. Acquire and final return values come from their marks. The release tail is no-link, with the original `ra` and stack restored. The final caller continuation is observed but not executed. The child's internal C call is part of the projected put, not a lock-history frame.
- **Lock accesses:** ordered, PC-attributed `detail` records supply actual callback widths and words. Fixture targets and native sites must agree. For `status_retired`, the adapter also requires the immediate successor of the verified load to be reached: completion is inferred from these two observations in ordinary emulator RAM, not from a post-load register snapshot. At a status stop the load is absent from `pcs` and `detail`; the exact `halt` supplies the attempt and pending stop. The CPU release store is a separately attributed write (with its successor reached), never inferred from the tail or the bookkeeping.
- **Bookkeeping:** parent writes match the documented native store sites. Child writes are classified by observed fixture target and by execution inside the verified `.return_text` extent between source entry and source return. No child store PCs are guessed. The report contains role labels, counts and milestone values, not raw addresses, images or memory contents. The certificate itself neither needs nor computes a port address or an ownership map.

Evidence: **s1:3–5** describes the public and stopped boundaries; **s2:29–36,56–70**, **s3:26–60**, **s4:16–41** and **s5:11–13** identify the native roles, writes and linkage. **s6** documents the limits of the earlier stop-point model. **s7–s9** describe checked inputs, observation fields and the legal cases. **s12:36–51**, **s17:15–19** and **s18:19–23** identify the checked child body and glue. The existing **s13** and **s15** receipts report normal helper visits and zero reads at the status-entry cut, respectively; they are not used as observations by the adapter.

A certificate checks supplied labels and ordering, not their provenance. The offline adapter relies on the pinned local inputs and the runner's ABI and memory checks. Neither the fixture read nor the CPU release store measures a hardware grant, physical arbitration, mutual exclusion, DMA/device retirement, or buffer ownership/reuse. Neither layer is an admission or release gate. There is no device access or reclaim of pending buffers.

## Tests

With Python 3.10+ and these files in the same directory:

```sh
python3 -m unittest -v test_w25_lock test_actual_lock_history
```

This uses synthetic observations only, including every proper prefix, malformed identities and links, ordering and width errors, duplicate events, and projector controls for missing/inconsistent raw evidence. No image, emulator, device, network or download is needed.

In the verified local sandbox only, with `return_run` and the existing checked loader inputs available:

```sh
W25_ACTUAL=1 python3 -m unittest -v test_actual_lock_history
```

The opt-in test calls `actual_inputs()` and checks both outcomes for every fixture and image. Missing or invalid inputs fail the opted-in test rather than skipping it. The staged modules and tests have not been executed here.
