# Native stage-consumer backpressure

Run locally from the project root with the coordinator's `stage_guest` / `stage_build`, their checkpoint dependencies, and RISC-V Unicorn available:

```sh
PYTHONPATH="$PWD/research/checkpoints/2026-12-04-npu-stage-consumer${PYTHONPATH:+:$PYTHONPATH}" \
  python3 /path/to/private/backpressure15.py
```

The CLI takes the selected and consumer **runtime** pairs from `stage_build.published` in an empty temporary directory. With those pairs already in hand, use `backpressure15.run(selected_pair, new_pair)` (each pair is `(CODE bytes, DATA bytes)`). It raises on failure or returns a JSON-compatible trace per case. The semantic traces must match; scheduler transfer/return PCs are reported separately. No raw or manually provisioned pair is substituted.

| Case | Host head / fragments | Expected discriminator |
| --- | --- | --- |
| Initial refusal | 0 / 2 | Zero budget: one refused call and wraparound pulse per sibling; neither publishes. |
| Immediate retry | 511 / 2 | Clear owner on the first returned refusal; the first retry succeeds without a countdown. |
| Retry after delays | 511 / 7 | Two failed retries each run 8,000 decrement stores before the third retry succeeds. All seven publish; crosses the reader's five-record boundary and both ring wraps. |
| Held to exhaustion | 19 / 2 | Each sibling gets two refused retries (including the trailing delay after the final retry), yet both IDs are reclaimed and no slot is published. |
| Sibling budget | 23 / 3 | Raise cap 1→2 at the first sibling's final countdown edge. It still drops; the next sibling samples 2 and succeeds on retry two. Its bytes go to the unchanged producer slot. |
| Late release | 511 / 3 | Publish the first sibling, then clear the middle sibling's lookahead after its last countdown store retires. The middle still drops; the last sibling uses its host slot without rolling back the first. |

`indicate` fills the queue through the public reader on each admitted pair. The only later stimulus is a fixture-RAM owner bit or budget halfword, changed at an observed scheduler return or after the terminal countdown store. Scheduler ABI and returns are read at native entry/return edges; a refusal must have the real lookahead read and two index writes but no descriptor writes or DMA. Success requires ordered descriptor/fence/index events and retired descriptor and payload bytes. Each source keeps its staging record through its last attempt and native free, with checked semaphore, free-list, clear widths, and one final halfword cursor store. Both paths must finish normally; a park or instruction-limit stop is not refusal evidence.

**Limits:** These are unexecuted proposals. The RAM changes are deterministic emulator stimuli, not timings or concurrent-host guarantees. The countdown probe checks the 32-bit stack decrement-store idiom, not wall time. The GDMA and semaphore devices are the existing synthetic models. The tests cover fully gathered, well-formed secondary RX frames; they do not qualify malformed/partial gathers, startup/admission, other harts, physical ordering, or any production gate.
