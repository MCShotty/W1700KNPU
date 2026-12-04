# Primary RX ordering preservation audit

These files perform a static inspection of three existing Linux-loader output windows. Nothing is patched, installed, or run on a device. The following are reproduction commands, not a log of runs performed for this delivery.

## Run

Use Python 3.10+ with `audit_primary_order.py`, `primary_order_rv.py`, and `test_primary_order.py` together. The offline CLI needs the checkout containing the s4 `stage_views.py` provider and its `stage_build` dependencies. For fresh windows use the checkout's existing provider setup (including `/dev/shm` as required by s4):

```sh
python3 audit_primary_order.py --repo /path/to/checkout
```

Alternatively supply the existing checked-output cache: `--cache /path/to/cache` (subdirectories `selected`, `reader`, `consumer`, each with `CODE` and `DATA`). Cached bytes are matched against the published-window pins; this is not a fresh loader run. Do not put build/raw DATA into this cache. A successful CLI produces JSON; an unidentified pair or failed assertion produces no success receipt. An importing caller can pass the provider's three byte pairs directly to `audit(views)`; that API checks identities, not how the caller obtained the bytes.

```sh
python3 -m unittest -v test_primary_order
RXP_ORDER_REPO=/path/to/checkout RXP_ORDER_CACHE=/path/to/cache \
  python3 -m unittest -v test_primary_order.CheckedLoaderTests
```

The first command includes synthetic decoder/semantic mutations and skips the checked-window tests unless `RXP_ORDER_REPO` is set. For the second command omit `RXP_ORDER_CACHE` to use the real provider's publication path. Removed fences (even with a decoy at a different address), two misplaced fences, changed operands/mode, retargeted JALs, incorrect link, owner dependency, producer width, continuation barriers, and mixed published DATA have distinct checks. Instruction mutations exercise the lower-level decoder checks; they do not register mutated inputs as checked loader pairs.

## Evidence and scope

- **Loader identity:** s4 supplies the real loader proof. Production TX7 pins come from s7 and s6's parent row; the reader and consumer pins are from the successful `copied` and `runtime_data` rows of s5 and s3. These are three distinct CODE/DATA pairs. s6's scheduler is not a fourth pair. The audit independently verifies exact hashes before decoding any view; the synthetic DATA swap is an input-gate test, not a rerun of the kernel's mixed-raw-file negatives.
- **Replay:** the CODE mapping is indexed by RV32 PCs from `0x84000000`, cross-checked by the native call sites and addressed hooks. Decode the linkless JAL at `0x8400f5fe`, the 16-byte body at `0x8405402c`, and the linkless JAL back to `0x8400f602`. There must be two ordinary FENCEs bracketing the offset-zero word store, fed by the replayed stack load. Report encoded `fm`, predecessor/successor masks and register fields. Exact selected instruction equality rejects both weaker and stronger replacements. The catalogue describes the replay but does not supply its operand words; synthetic fixtures are not used as the selected oracle.
- **Producer continuation:** rooted at the decoded resume PC. The check follows bounded direct edges to the first non-stack integer store or return. If the writer returns first, it follows the link continuation of a native RV32 call in an evidenced poll/scheduler window whose target has a bounded direct CFG to the writer hook. Distinct first-store PCs in one continuation, unexpected barriers and unresolved continuation transfers are errors. The receipt gives the actual store PC, width, value/base register and offset; the interpretation as the handoff's producer write uses s7. Retention of selected instructions is distinguished from a separately discovered route through a scheduler detour. This bounded check neither proves branch feasibility nor infers effective bus addresses.
- **Native ABI and misplaced fences:** the s8 caller window decodes three admission checks, two separate `a0` lane constants and `jal ra` links at `0x8400e500` and `0x8400e510`. In the original s2 `0x8400a3f6` body the checker verifies the saved link/return, ninth argument word at `0(sp)`, publish call and result branch, and the free edge. These caller/worker spans have no MISC-MEM at instruction starts and must be identical to selected. The stage hook at `0x8400e51e` is separate. The no-extra-barrier check covers these spans, replay, and inspected producer prefixes, not the whole firmware image.

No new ordering policy, Linux consumer validation, DMA visibility, IRQ behavior, cold boot or physical execution is established here. In particular, s7's prior modeled snapshots explicitly allow Linux to consume after ownership is visible even if the producer register has not advanced. An unchanged producer index is not evidence of consumer exclusion. The included tests and integration commands have not been run as part of this delivery.
