# Hart-2 startup and cold-admission checker

Read-only analysis of the W1700K RV32 CODE images and the public checkpoint receipts. The checker does not start a guest, evaluate a gate with invented inputs, perform MMIO, change code or state, or offer a way to re-enter a service behind the gate.

## Run locally with the supplied inputs

`W23_PARENT`, `W23_TX7`, and `W23_RETAIL` point to the local raw CODE files named in s1. The parent for this assignment is **experimental W22**, not TX7. All three whole-file SHA-256 values must match the fixed role pins before any CODE is decoded. There is no digest override. The two native worker service-call signatures establish the file-offset-to-PC mapping; the s8 caller, original-pop, and source-startup window hashes independently cross-check the W22 mapping.

```sh
python3 core2_admission.py --root "$W23_ROOT" > report.json
python3 -m unittest -v test_core2_admission
```

`--root`/`W23_ROOT` denotes the checkout containing `research/checkpoints`. If omitted, the checker looks for the catalogue paths relative to the current directory, the module directory, their ancestors, and `/shared`. Individual local receipt paths can instead be set with `W23_BOOT`, `W23_GATE_OWNER`, `W23_RUNTIME`, `W23_PAIR`, and `W23_FULL_PAIR` (s6–s10). The integration tests require the actual three images and receipts and do not skip on missing inputs. For the small encoding/parser tests alone: `python3 -m unittest -v test_core2_admission.DecoderTests`.

## Static control flow

The hart-2 startup entry is `0x8400ee0a`; the worker entry is `0x8400ec48`. The stock startup thunk has a `C.JAL` at `0x8400ee0e`, with link `0x8400ee10`, not `0x8400ee12`. The link is an architectural value; the native worker is a loop, not evidence of a return to the thunk. The report walks real instruction boundaries in each image and compares the startup/outer/idle lanes against retail. `images.<role>.selected_admission_sites` gives the actual new or retargeted direct transfers and the retail instruction slots they overlap, including both slots if a wide instruction replaces two compressed ones. `admission_comparison` compares the selected PCs and transfers between W22 and TX7. This is a static classification by native control-flow stage, not a claim about the outcome of any admission helper. The separate cold-owner wrapper call is `0x8400e37a -> 0x84047000`, link `0x8400e37e`, in the selected images; the retail bytes at the comparison address are not imported as a selected call.

The native startup waits on the word at `0x3e904708`, then tests byte `0x3e9046fa != 0` and byte `0x3e9046f9 == 3`. The native outer/idle mode reads use **f9**, and the native idle/exit stores set/clear **f7**. None of those addresses is the receipt's sampled **f8** mode. The native f7 flag is not evidence of a write to the separate per-hart barrier words. Gates or their replacements must not be evaluated by substituting the f8 sample for either native byte.

Later in the worker, native room calculations and unsigned comparisons choose whether to call the credit helper. On a credit path, the post-credit `BNE` skips service when the 16-bit room-minus-one is 5; otherwise the site calls service with that value minus 6 as its second argument. These are ring paths, not additional startup/outer/idle admission sites:

| Band | Credit `C.JAL` → `0x8400e87a` | Architectural link | Service `JAL` → `0x84009da4` | Architectural link |
|---|---|---|---|---|
| 1 | `0x8400ed20` | `0x8400ed22` | `0x8400ed8e` | `0x8400ed92` |
| 0 | `0x8400ed68` | `0x8400ed6a` | `0x8400edd8` | `0x8400eddc` |

Those possible edges do not prove a descriptor, credit, or owner is available. In the W22 service, the original ID-pop call at `0x84009e74` links to `0x84009e78`. The later ordinary handoff and publisher sites link to `0x84009eba`, `0x84009f5c`, and `0x84009fa2`. Keeping these links and contexts separate avoids counting a pop, handoff, or cursor publication as admission.

## What the natural TX7 cold owner receipt establishes

In s7's selected nonphysical observation window, the wrapper at `0x8400e330`, gate call at `0x8400e37a`, and cold gate entry at `0x84047000` each have one entry; the barrier-poll entry at `0x840400b2` has nine. The selected gate-return PC `0x8400e37e`, start-store PC `0x8400e38a`, and the other selected open/idle/prepare/arm/release and later gate PCs have **zero observed entries**, not a proof of architectural impossibility or absence outside the window. There are no recorded adapter accesses in that scope, and the receipt says the observer did not write guest state or read MMIO. The scope starts before the first wire callback and ends at terminal sampling; it excludes pre-wire execution and Python instruction/MMIO hooks during isolated accelerated RRO slices.

At terminal sampling, admission is closed and inactive (`closed=1`, `active=0`, six deferred-domain words zero, `fault=0`). The barrier has `request=1`, `armed=prepared=released=fault=0`; all eight `parked` words are 1, eight `ready` words are 0, and five `drained` words are 0. The `1.after` anchor instead has eight zero `parked` words. The terminal worker record is `feature=0, mode=3, service=1, start=0`. Setup completion and those worker fields are sampled values, not a grant or evidence that service code ran.

This is evidence of the selected wrapper/gate/poll PC entries and of the recorded closed/parked **state**. It does **not** establish that hart 2 entered `0x8400ee0a`, `0x8400ec48`, or any particular startup, outer, idle, credit, or service site. Even an aggregate mask derived from all eight set words cannot identify the writer, how a word was set, an executed instruction, or a hart's parked PC. Slot 2 being 1 adds no such attribution. The zero start sample is not a continuous trace, and f8=3 neither establishes f9=3 nor establishes fa at the worker's read. The trace also does not establish a device IRQ, hardware grant, DMA completion, or per-engine retirement.

Separate contexts: s6 reports a hart-0 modeled boot comparison and closed/parked samples, not a hart-2 trace. Its `child` is W22; the boot/runtime receipts' `parent` is an older experimental image, not this assignment's TX7. The boot source-startup ID-pop link `0x84055c34` is distinct from both the worker thunk link and the runtime pop link. s8's no-descriptor, empty-pop, and owned cases are isolated service-boundary evidence with modeled hart ID and no device IRQ; stopping at the handoff helper entry is not completing handoff or passing natural admission. s9 and s10 are later handoff/loader comparisons, not natural-start evidence.

## Stable report and QA boundary

On success, the CLI emits `core2-admission-report/v1` as sorted-key compact JSON with one trailing LF, no file paths or timestamps. Addresses and words are JSON integers; `link` is null for no-link transfers. `images` and `retail_native_conditions` contain static facts; `natural_owner`, `boot_context`, `runtime_context`, and `pair_context` are receipt projections with scope. The validator checks the selected receipt identity/schema, exact observed PCs and typed vectors, and cross-checks recorded links and fingerprints against pinned CODE. `receipt_sha256` records the actual input receipt bytes' digests for reproducibility, not signatures or independently supplied whole-receipt pins. Identity fields such as `source_lock` and `stage_capture` are receipt fields, not hashes of those JSON files. Mismatches cause a diagnostic and exit 2, not a success report.

Host QA exercises the three real images and s6–s10; negative controls use in-memory copies only: changed/truncated/substituted CODE, a mid-JAL address, wrong destination/link register, changed conditional edge and missing selected outer transfer, scalar/boolean/shortened barrier or admission words, wrong selected PC/count/window, wrong boot/runtime link, and injected IRQ/selection claims in receipts. The local source excerpts were inspected; the tool and tests have not been executed here.
