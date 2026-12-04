# Core-2 service ledger (W22 → W23)

`service_ledger.py` emits a JSON ledger for one pinned image tier. It reads files only: it does not build, patch, load, emulate, enable, or deploy anything. `service_evidence.py` supplies the catalogue field checks; `test_service_ledger.py` separates structural negatives from tests on actual host images. The proposal and tests have **not** been run here.

## Run

The default tier is W22 even if W23 files are present. `publisher` is opt-in, and `forward` requires the verified publisher parent, not just W22 and the full child. The existing local file bindings are:

| Role | Local environment binding |
|---|---|
| W22 experimental raw CODE, always required | `W23_PARENT` |
| Production and retail comparators, never admissible as the experimental parent | `W23_TX7`, `W23_RETAIL` |
| W23 publisher raw and ELF | `W23_CHILD`, `W23_CHILD_ELF` |
| W23 full forward raw and ELF | `W23_FULL`, `W23_FULL_ELF` |
| Direct W20 raw comparison, if available | `W20_CODE` or `--w20` |

```sh
python service_ledger.py --tier w22
python service_ledger.py --tier publisher --band-receipts /local/band-handoff
python service_ledger.py --tier forward --repo /local/checkout --require-receipt-files
SERVICE_LEDGER_REQUIRE_ACTUAL=1 SERVICE_LEDGER_REQUIRE_RECEIPTS=1 \
  W23_REPO=/local/checkout python -m unittest -v test_service_ledger
```

The optional ELF checks use `pyelftools`. `--repo`/`W23_REPO` locate the catalogue under `research/checkpoints`; `--band-receipts`/`W23_RECEIPT_DIR` can point directly to the directory with the real W23 `PAIR.json`, `FULL_PAIR.json` and `BOOT.json`. The verifier cross-checks the consumed fields against the catalogue and ties them to pinned images, ancestry, sections and execution scope. It records each loaded receipt's file SHA-256, not a claim about the digest algorithm behind a receipt ID. Without the receipt files, it can use the checked catalogue projections, explicitly labeled as such. Malformed or contradictory supplied files are rejected, not replaced. `--require-receipt-files` requires every used JSON receipt. The real-image tests fail on missing tier/comparator inputs with `SERVICE_LEDGER_REQUIRE_ACTUAL=1`; the direct W20 raw test is optional. Neither DATA images nor hardware traces are re-executed.

## What the ledger owns

Ranges are half-open. A patched call or stationary relabel **replaces** its old classification at that VMA; it is not added to the containing function. Edges, call counts, trace samples, test-only copies, padding and unbounded helper bodies carry no byte credit. The bounded native slice is `[ee0a,ee10)`, `[ec48,ee0a)`, `[e87a,ec48)`, `[9da4,9fc8)`, `[4c16,4ccc)`, `[f1b4,f1ea)` and `[f1ea,f528)` (addresses in this section have prefix `0x8400`). It includes the three worker detour instructions, not the unbounded bodies at their destinations. `4b96` (return-ID), `48f4` (diagnostic), `bad6` (diagnostic/delay boundary) and `53a6` (special-path helper) are entry-only. The existence of a call to a helper is not evidence of its extent or completion.

| Route | Call site → W22 target | Architectural link |
|---|---|---|
| Hart-2 entry to worker | `ee0e → ec48` (compressed) | `ee10`; no worker return observed |
| Worker band-1 / band-0 special | `ed20 / ed68 → e87a` (compressed) | `ed22 / ed6a` |
| Worker band-1 / band-0 ordinary | `ed8e / edd8 → 9da4` | `ed92 / eddc` |
| Ordinary original runtime pop | `9e74 → 4c16` | `9e78` in every tier |
| Ordinary writer | `9eb6 → f1ea` | `9eba` in every tier |
| Batch / residual publisher | `9f58 / 9f9e → f1b4` | `9f5c / 9fa2` in every tier |
| Return old ID / diagnostic-delay | `9f6c → 4b96`, `9fb8 → bad6` | `9f70`, `9fbc` |
| Worker startup diagnostic | `eca4 → 48f4` | `eca8` |
| Special diagnostics / helper | `ea3e / ea72 → 48f4`, `eb32 → 53a6` | `ea42 / ea76`, `eb36` |
| Original writer diagnostics | `f476 / f48a → 48f4` | `f47a / f48e` |

The W22 startup pop is **not** the `9da4` runtime pop. W20 and W22 share the compressed call at `0x84055c32` and link `0x84055c34`; the materializer at `0x84055bf2` changes from ADDI to LUI and the startup binding changes from `0x84004c16` to `0x84057000` (144 linked bytes). s8/s9/s12 bind the indirect target; s9 also binds the byte-identical original runtime caller and pop in W20/W22. The 2,048 startup calls per cohort are executions, not more code. The W20 anchor C references and W17 isolated leaves in s10/s11 are not additional linked code.

## Qualified W23 deltas

* **Publisher (s13):** the two JALs alone select `0x84057200`, keeping the true links above. `.band_publish` is `[0x84057200,0x84057230)`. The original `f1b4` and `f1ea` remain. `.band_record` at `[0x8400f386,0x8400f3e4)` and `.band_special` at `[0x8400f508,0x8400f510)` are checked **stationary symbolic** code: 102 existing bytes, zero raw changes. The writer call still selects `f1ea`.
* **Full forward (s14):** one more JAL selects `0x84057400`, keeping `9eba`. `.forward_text` occupies `[0x84057400,0x84057602)` and is executable. `[0x84057602,0x84057604)` is not credited. `.forward_constants` at `[0x84057604,0x8405763c)` is **56 bytes of read-only data**, not instructions. Publisher routes are inherited once; the original writer body is retained, not deleted.

| Immediate-parent comparison | Rebound calls / overlaid bytes | New C text | Existing symbolic bytes reclassified | New RO table | Envelope of possible raw differences |
|---|---:|---:|---:|---:|---:|
| W22 → publisher | 2 / 8 | 48 | 102 | 0 | 56 |
| Publisher → full | 1 / 4 | 514 | 0 | 56 | 574 |
| W22 → full | 3 / 12 | 562 | 102 | 56 | 630 |

The actual raw diff is computed byte-for-byte (including unchanged bytes within a JAL, text or table extent). Changes outside the listed nonstationary sections are refused. The independent section/route checks constrain writes to the original three call instructions and the exact approved sections inside the separate s1 windows. Raw, ELF and receipt section digests must agree; ELF section flags check text versus table, not runtime page permissions. The retained caller, pop, writer/publisher bodies, hook targets and any fences outside the explicit JAL overlays are not reclassified as new C. An unselected tier remains zero-credit relative to the chosen inventory.

| Scope (not additive across rows) | W22 | Publisher | Full forward |
|---|---:|---:|---:|
| Bounded local executable union, including retained original bytes | 3,044 | 3,092 | 3,606 |
| Local executable + separately typed RO data | 3,044 | 3,092 | 3,662 |
| Project lineage checked/linked executable subtotal | 1,652 | 1,810 | 2,328 |

The project subtotal has a different meaning from the local slice. In the receipt-bounded lineage, s11 contributes a 734-byte W17 union; W20 preserves the four-byte public detour and has 1,504 section bytes (overlapping the W17 prefix/leaves, so **1,508** total, not `734+1504`). W22 adds the 144-byte startup-pop body and overlays, rather than adds, the 4-byte materializer. Publisher adds `8+48+102=158` **classified** code bytes to this subtotal, of which 102 already existed in raw. Full adds `4+514=518`. Overall the W23 classified code delta is 676 in that subtotal; 562 bytes are new executable occupation. These are not estimates of total recovered firmware. Inherited reservations, unbounded selected helpers, raw bodies with no source reconstruction, and unresolved behavior preclude such a claim.

## What was actually observed

* **Reset (s15):** in each of the W22, publisher and forward loader-reset cohorts, hart 2 reaches `0x8400ee0a`, `0x8400ec48`, startup hook site `0x8400ec7e` and its selected entry `0x84045744`; hart 2's terminal PC is `0x840400b2`. The samples are admission `0`, all eight parked. Other worker hooks (`ecc2 → 0x84045878`, `ece6 → 0x840459a4`) are statically selected but not observed at reset. There is no observed `9da4`, native/source writer or native/source publication. The public cold gate `e37a → 0x84047000` with link `e37e` is a distinct earlier selected edge, not evidence of gate release.
* **Isolated W22 runtime (s9):** the two ring fixtures without a descriptor return without a pop. The empty pop returns `-1` at `9e78`. Owned cases observe original pop return and stop at the writer entry, and diagnostic cases stop at `bad6` entry. None starts from admitted `ec48` service.
* **Isolated W23 service proof (s16/s17):** legally available modeled slots allow CPU service on the three images with original pop, nested handoff, and batch/residual publishing (including wrap and a capped budget). CPU stores, offered reads, retired CPU instructions and an unresolved read stopped at its own PC are different facts. A pending readback can have earlier source-slot rearm without source-cursor advance or publication. This is not live admission, device IRQ/READY, Linux RX, physical DMA, engine completion or TX-owner release.

The test suite checks the actual W22/production/retail pins, both W23 raw/ELF pairs, exact diff envelopes and true links. It also refuses cross-tier images/ELFs, overlapping owner spans, a table marked executable, a redirect with the wrong target/width/link register, changes outside the granted envelope, and promotions of a closed reset or unresolved access. All negatives are static input checks; no fixture forces a live gate, IRQ, completion or ownership transition.
