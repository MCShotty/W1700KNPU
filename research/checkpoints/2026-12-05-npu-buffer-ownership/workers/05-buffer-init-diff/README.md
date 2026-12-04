# Native buffer-init effect check

Use Python 3.10+ and Unicorn 2.x with RISC-V support. `W22_TX7` and `W22_PARENT` are local paths to the full production-selected and corrected W20 **raw CODE**, respectively (s1). With these configured:

```sh
python3 buffer_init_diff.py > buffer-init-effects.json
python3 -m unittest -v test_buffer_init_diff
```

The first command requires both paths (also accepted as `--production` and `--w20`), and checks each requested full SHA-256 before any emulation. Optional `W22_RETAIL`/`--retail` adds a third pinned image. The original-image unit tests skip individually when their path is absent; a supplied but incorrect or unreadable file fails. No original bytes are distributed or written out. These commands and tests are provided for local QA; **none were executed here**.

## What a successful run compares

- Executes `0x84004ccc` and `0x84004e76` from each raw image on a fresh Unicorn RV32 instance. The `c.jal`s execute natively; at `0x84005200` the harness observes the real `a0`, caller PC, `ra`, and frame alignment, stops before the getter body, and resumes at the observed link with the fixture result in `a0`. Caller-saved temporaries are clobbered. No code bytes are patched.
- Compares every ordered non-stack write (address, width, value), the getter IDs/results `0x8a`, `0x12`, `0x1d`, and the resident pool-slot read against a separate Python specification of the s4 worker. Also compares the complete final bytes of all mapped data regions: both indexed halfword tables (`0x4000`, `0x7000` entries), the `0x7000` halfword zero pass, both 16-byte canaries around each, pointer stores and cursor resets, and bytes that should remain untouched. The two fixtures vary the returned bases and address order. The reference is not the C compiler's output.
- Separately checks the native calling convention against s2/s3: incoming `gp` is x3, the selector is void with no frame, and `4e76` has the expected 16-byte frame, spills and reloads, `sp`/`gp`/`tp`/saved registers restored, and `a0=0`. Both return through the original link to the sentinel. The checker samples the two table register cursors/indices and the pool end cursor at exit from each loop, not just the final `a0`.

## Output and scope

`native` and `reference` each get their own ordered-effects, ordered-writes, non-stack-memory, and composite SHA-256. Actual memory is sampled from guest RAM; reference memory comes only from its own writes. Exact events and bytes are compared before hashing. The same canonical JSON encoding preserves widths, guest addresses, and event order; native PC, frame accesses, and register observations are in `native_abi`, not hidden in the effect digest. The CLI also checks cross-image equality **within each fixture** and the shared selector-store prefix. It does not claim the raw images are identical.

The **output clock** is the zero-based ordinal of a non-stack effect, not elapsed time. Static expectations: `4ccc` has eight writes; `4e76` has 73,743 non-stack writes, three getter entries, and one pool read (73,747 effects). Getter entries are at ordinals 8, 16,396 and 73,743. Native instruction counts are reported separately and are not hardware cycles.

The pool slot is nonzero in the initial snapshot. The harness neither publishes one during execution nor simulates a delay, interrupt, or ready signal. The real getter, a zero-slot wait, hardware readiness/order/timing, physical ownership and engine retirement or reclaim are not verified. A stable effect sequence and a returned zero do not establish any of those lifecycle properties.
