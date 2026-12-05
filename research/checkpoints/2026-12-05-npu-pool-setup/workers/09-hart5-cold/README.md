# Hart 5: passive cold-window verifier

`hart5.py` checks one hart-5 `work_trace.Worker.result` against the **supplied original CODE bytes** mapped at `0x84000000`. Use the unchanged image corresponding to the capture, not a rebuilt image or a different cohort. The verifier does not collect a trace, execute instructions, or prove the provenance of either input.

```sh
python3 -m unittest -v test_hart5
python3 hart5.py worker-result.json /local/path/to/original-code
```

The JSON input is the result object itself, not `BOOT.json` or a checkpoint wrapper. From Python, call `verify(result, image_bytes)`. Both a native pending tuple and a JSON pending array are accepted. The CLI reads the supplied local files and prints a summary to stdout.

| Outcome | Meaning |
| --- | --- |
| `consistent` (exit 0) | The supplied result passes the checks below. Counts and observations apply only to its capture window. |
| `no-observation` (exit 0) | Python `None` or JSON `null`: no Worker result was supplied. This is not a measured zero. |
| `contradiction` (exit 1) | A supplied result disagrees with the schema, image, or checked observation. The Python API raises `Contradiction`. An empty object or a supplied result with no caller/entry is not a valid empty capture. |
| `input-error` (exit 2) | The CLI could not read or parse an input. |

## What is checked

- **Public invocation:** exactly one caller at `0x8400e7fc`, with its recorded word matching the image. The four-byte transfer must write `x1`, with fallthrough `0x8400e800` and destination `0x8400cb0e`. The entry hook must record that PC, RA and the caller's SP. For computed jumps, the verifier checks targets from the image and any available operand (`x0` or saved SP); an unsaved base register is not reconstructed. In that case the incoming target evidence is the producer's caller check paired with the captured entry, not an independent register read.
- **Owner fetches:** instruction starts are in `[0x8400cb0e, 0x8400cd1a)` and the bytes fit in the image. The sorted histogram, total, single entry fetch, first up to 12 PCs, last PC, and sampled ordinals must agree. The owner hook counts by address even before entry; the verifier does not invent an entry ordinal when it isn't sampled. `owner_stream` is checked for lowercase SHA-256 hex shape only. The producer hashes the ordered `<IIB` records (PC, word, size); a histogram and prefix are not that stream.
- **Outgoing evidence:** source bytes, decoded `rd`, fallthrough, and encodable targets must agree. The decoder covers RV32 JAL/JALR, their compressed jump forms and integer branches. A conditional branch check does not establish which predicate held; a jump with an unsaved base is checked for destination shape and capture consistency. Issues are bounded by recorded source fetches; an observed fixed outgoing jump cannot omit its issues. Arrivals count target block hits from the producer, not merely destinations from decoding. They may not exceed issues or claim hits outside the copied-image block hook. The only allowed shortfall is the one matching pending issue. A helper `link_visits` count is bounded by eligible later owner fetches at its fallthrough, not by its arrivals; the producer checks RA and SP for each such sample.
- **Park and original resume:** the first park record must agree with its count and owner ordinal; it need not be the end of the window. The before-first-park block budget is applied only where supported by the sampled order. `terminal_pc` is a snapshot, not an arrival or return witness. An original-link row must be `[original link, original RA, original SP]` after entry. A row with different registers is a contradiction to an ABI-matching resume, even though the raw hook may have hit that PC. An empty `original_link_visits` means `original_resume: no-observation` in this window. A helper link, a park hit, or the terminal PC cannot stand in for this check. A matching sample does not reconstruct the instruction or path that led back.

## Evidence and limits

- The scope and base address come from `INTERFACES.md` (s1); the owner range, hooks, result fields, and count semantics come from `work_trace.py` (s5). `registration_observed` must be the producer's `False` sentinel. It is not evidence that registration did or did not happen outside this observer.
- The earlier W27 `BOOT.json` (s2) recorded hart 5 at `0x8400cb0e` with RA `0x8400e800` and zero visits to the listed secondary sites in those resets. `CALLERS.json` (s3) and `secondary_cold.py` (s4) explain the static sites and the older PC/RA observations. Those are not substitute caller samples, current outgoing counts, current parks, stream digests, or evidence of a current return.
- This is ordinary offline validation of a passive unmodified-startup capture. It does not follow arbitrary targets, run a guest, access hardware, modify state, generate events, or make claims about a device, lock ownership, admission, or completion. Missing observations do not justify extending or intervening in the run.
- The unit tests construct synthetic bytes and result objects, including a helper park with no original resume, a pending transfer at the terminal snapshot, a witnessed original-link resume, and contradictory bytes, registers, ordinals and counts. They require neither a real image nor an emulator. No new measured hart-5 values are supplied here; the tests were not run as part of this proposal.
