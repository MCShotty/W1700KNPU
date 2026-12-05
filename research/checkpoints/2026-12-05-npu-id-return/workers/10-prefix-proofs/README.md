# W25 ordinary caller prefix verifier

`verify_prefix(fixture, records)` checks a chronological prefix for one ordinary caller of `0x84004b96`. It returns a `Prefix` (accepted actions, recorded writes and cut information) or raises `PrefixError`. It consumes records only; it neither collects a trace nor executes guest code.

## Record format

`Fixture` holds the executing hart, original caller continuation (`return_pc`), incoming RV32 `a0`, `gp`, table base, word limit and the initial cursor, selected slot and total. Use `stats_ctx=0, stats=None` for no statistics; a nonzero context requires its initial word count, even if that count is zero. The fixture is for isolated, aligned, nonoverlapping tracked cells with no other writers.

Supply `Action(label, args)` records in the order below. Normalize from the observed action, not from a PC prediction or an end-state diff. Widths are in bytes.

| Label | `args` | What was observed |
| --- | --- | --- |
| `caller_entry` | `(0x84004b96, return_pc, hart)` | Ordinary linked transfer to the public entry with the caller's continuation. |
| `acquire_request` | `(0x3e901bc4,)` | The acquire request for this descriptor, not merely entry to the acquire helper. |
| `status_retired` | `(reported_hart, bits_match)` | An actually retired ordinary status read. The recorded identity must match the executing hart and the normalized flag check must be `True`. |
| `table_store` | `(table + 2*old_cursor, 2, value)` | Halfword write of low 16 bits of `a0` to the old slot. |
| `counter` | `(0x3e901bb0, 4, value)` | Total increment modulo 2³². |
| `cursor_store` | `(gp + 0x7ec, 2, value)` | Write `(old_cursor + 1) & 0xffff`, or zero if that halfword equals the word limit. |
| `stats` | `(stats_ctx + 0x4c, 4, value)` | Word increment modulo 2³²; required iff the context is non-null. |
| `tail_release_store` | `(0x3e901bc4,)` | Observed store in the tail release for this descriptor, not the jump to the helper or the return. |
| `caller_return` | `(return_pc,)` | Observed return to the original caller continuation. |

`Action("status_pending")` is the alternative to `status_retired`: an explicit stop at the status instruction's entry, before the load retires. It has no payload, does not stand for a status value or failed status, and no caller actions can follow it in that capture. A prefix ending after the request without that marker makes no claim about where execution stopped. `next_label` describes only the ordinary trace grammar; it is `None` at either the pending stop or the caller return. `stopped_at_status` and `returned` distinguish them.

A `Sample(address, width, value)` is an already recorded passive observation of one tracked cell at its position in the trace. It can be interleaved with actions or taken at the same frozen cut after a stop. It neither advances the sequence nor counts as a status load or store. The verifier checks samples against only the writes seen so far. `Prefix.writes` consists of observed bookkeeping and tail release stores, including stores of unchanged values. An unchanged sample alone cannot distinguish a same-value store from no store.

For example, a pending cut with no bookkeeping or release stores:

```python
from w25_prefix import Action, Fixture, Sample, verify_prefix

f = Fixture(hart=1, return_pc=0x84001002, a0=0xabcd0013, gp=0x10000000,
            table=0x20000000, limit=128, cursor=37, slot=0x55, total=10)
p = verify_prefix(f, [
    Action("caller_entry", (0x84004b96, f.return_pc, f.hart)),
    Action("acquire_request", (0x3e901bc4,)),
    Action("status_pending"),
    Sample(0x2000004a, 2, 0x55),
])
assert p.stopped_at_status and not p.returned and p.writes == ()
```

## Baseline tests

With Python 3.9 or later and the files in the same directory:

```sh
python3 -m unittest -v test_w25_prefix test_actual_prefix
```

The default suite uses only the standard library and invented observation records. It covers every ordinary cut with and without stats, interleaved samples (including wraparound and a same-value table write), invalid ordering, stale or premature samples, and the adapter's status, release and caller boundaries. It does not import the guest runner. The invented status records are inert data, not replies to a caller.

## Optional local qualification

Only in the verified offline sandbox with `return_pair`, `return_run`, their existing dependencies and the checked loader publication available:

```sh
W25_ACTUAL=1 python3 -m unittest -v test_actual_prefix.ActualInputTests
```

`actual_prefix.actual_inputs()` returns a compact JSON-serializable report on success. It obtains CODE and initialized DATA from `return_pair.views()` and calls `return_run.compare` at each of the 26 cuts from **s9** (two harts, with/without stats, omitting the stats cut when absent). Each call starts a fresh ordinary public invocation on each image from the same initial snapshot. The adapter does not resume any stopped instruction. It uses the runner's existing normal CPU-owned fixture and pre-entry status, not a status override, injected grant, or helper completion. Nonzero hart identity is modeled by the runner as in **s7:189–199**.

On both sides the adapter checks ordered `events` against `detail` and `pcs`, uses checked transfer `marks` to bind the normal call and tail, and passes projected actions plus frozen-cell samples to `verify_prefix`. It uses **s13** for the recorded halt PCs and event digest, not as a source of semantic actions. The status cut must have the real halted load PC, no status read, and no acquire return. The pre-release cut has reached the native tail helper but not executed its port store. The caller cut must have that store and a checked return edge to the original caller; the caller's continuation instruction itself does not execute. Hence `Prefix.returned` is true there even though the runner leaves `ret` unset for all 26 cuts. For hart 0 the release word is unchanged across that store; the event, not the snapshot, records the write. Missing or different checked inputs fail the opt-in test rather than falling back to synthetic data.

## Evidence and limits

- **s1:3,5**, **s2:12–24,29–70** and **s16:12–23** define the ordinary path, bookkeeping order and widths, and native tail. **s6:102–108** describes checked views; **s7:143–213,228–245** supplies the trace and differential checks used by the adapter. The prior scripted helper completion in **s3:22–24** and delayed echo in **s4:21–35** are not used.
- The verifier checks a projected CPU-side prefix. It trusts the capture hooks and checked transfers. Neither a normal modeled status read nor a CPU release store proves physical arbitration, visibility to other agents, DMA retirement, or permission to reclaim a device buffer. There is no hardware access, failed-lock execution, IRQ injection or pending buffer reuse. The tests are proposals and were not executed in this environment.
