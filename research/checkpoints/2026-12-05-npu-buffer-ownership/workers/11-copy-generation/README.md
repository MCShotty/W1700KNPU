# Offline GDMA generation evidence verifier

Use Python 3.10+ (standard library only). Run from the proposal directory, pointing to a local checkout with the named source catalogue:

```sh
python3 -B verify_copy_generation.py --root /path/to/checkout
GDMA_SOURCE_ROOT=/path/to/checkout python3 -B -m unittest -v
```

The CLI prints checked JSON projections; exit 0 means **the named documents agree**, not that an engine drained. Exit 2 means a source read or consistency check failed. The verifier reads only s1–s7. It checks the JSON receipt values (including matrices and rejected controls) with duplicate-key rejection, both C files by line, and the relevant Markdown passages. The printed source-file hashes describe the inputs read; this is not image/ELF/capture authentication. No binary input, packet payload, emulator, device access, or modification of source/production paths is needed.

## Reading the result

* **Known route, not owner closure.** s2's retail CODE ID agrees with the retail label in s1. The links to `(hart, channel)` are by caller **and call site** in s4: `0x8400e87a @ 0x8400eb32 → (2,1)`, `0x8400f0c4 @ 0x8400f198 → (3,0)`, `0x8400f528 @ 0x8400f58e → (3,3)`. Neither the export nor the guard excludes other masters or unknown accesses.
* **Programmed is not started or retired.** s5–s6 specify the distinct GDMA aperture and a guard sequence, not a bus monitor or a generation tag. The modeled CT0 writes and result codes in s3 are checked against that sequence. `BUSY` precedes programming; `STALE_DONE` can have a clear write but no command. `TIMEOUT` only says the qualifying DONE-set/ENABLE-clear observations did not occur in budget. `ACK_FAILED` is not success. For example, `done_while_active` and `missing_completion` have identical device summaries, and `idle_without_done` has `enable=false` yet timed out. The summary `enable` is not a poll timeline or an independent bus sample. `copies` in that receipt is modeled, not hardware visibility. The 64-poll receipt is not the separately reported default-budget ELF.
* **No common copy generation.** s7 reports a same-owner mailbox/STOP lineage and worker/INGRESS words. It does not tag a GDMA operation. A STOP epoch, metadata sequence, hash, hart/channel coincidence or nearby observation cannot fill in a missing ticket. s3's modeled in-flight STOP case does not join to s7. The five `*_retire` edges named by s7 all remain unproven; the catalogue does not map them to five ABI bits. Pending TX remains retained. No copy-local result can attest all-domain protection, physical reclamation or restart.

## Passive comparison rule

`engine_ticket.py` is separate from catalogue ingestion. It can compare **explicitly tagged** programming/completion records from an independently established capture. Both records must carry the same capture, instance, channel, owner, boot, session, hart, engine generation and per-command ticket, with a unique qualifying completion after programming and within the supplied capture-local bound. The tags must have independent provenance and be unique per command as described in the API; this is not a decoder for any real GDMA ticket register. Raw CT0 ENABLE, independent bus-busy samples and DONE-bit samples remain observations of the lane, not implicit joins to the command. An ambiguous/reused tag, mismatched generation, or completion outside the window is not a match. No completion observed is ambiguous by default; only an explicitly covered window can report bounded absence, not hardware idle or absence of side effects. A successful match certifies only that record association, never retirement or drain protection.

The included tests are **proposed, not executed here**. The ticket tests compare inert metadata only. With `GDMA_SOURCE_ROOT` set, integration tests use the original catalogue and make in-memory negative edits; without it, the real-document tests are explicitly skipped. No historical guard test, payload, or device transition is replayed.
