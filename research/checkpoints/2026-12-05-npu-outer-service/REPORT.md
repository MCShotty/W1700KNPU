# The outer RX service in the experimental firmware pair

W24 integrates the two-ring RX service that was previously only a standalone comparison. Both images were rebuilt through the checked Linux loader. A normal RV32 caller enters the same public address in both; the candidate routes rings 0 and 1 to compiled C, which calls the original ID pop and the already linked C band forwarder and cursor publisher. This is CPU-side host-adapter RX to outgoing band TX. It is not evidence that a radio accepted or transmitted a packet.

## Image and loader

| Component | What changed |
| --- | --- |
| Public entry | One 4-byte jump at `0x84009da4`. Both original caller instructions and return addresses are unchanged. |
| Selector | 20 bytes at `0x84058800`. Selectors 0/1 enter the C routine with the incoming argument and return registers intact. On any other selector the displaced instruction is replayed and execution rejoins the original routine at +4. This fallback was checked statically; unsupported ring inputs were not executed. |
| Ordinary C service | 490 executable bytes at `0x84058814`. Pop, empty delay and original conditional put keep their selected native symbols. Forward and both publish sites resolve to the W23 C bodies. The put path is linked, not claimed as an exercised TX retirement. |
| All other code/data | No other CODE changes. The only raw DATA interval allowed to differ is the 32-byte embedded CODE digest. The egress component occupies `0x84058000`; it was not reused. Both selected RX fences and all admission checks remain unchanged. |

[Pair and exact extents](PAIR.json): CODE `493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab`. The [parent](../2026-12-05-npu-band-handoff/REPORT.md) is the full W23 forwarder pair, not its publisher-only predecessor or the selected production comparator. Two isolated builds produced the same ELF. [Ghidra](LINKED.json) corroborated all three linked ranges, including the fallback. Sixteen rehashed out-of-contract changes were refused.

[Eight fresh invocations of the checked Linux C loader](LOADER.json) captured raw inputs and post-run buffers: the candidate, its repeat, and the actual W23 parent produced the expected CODE and initialized DATA. The two production-crossed cases, two directly parent-crossed cases and payload corruption all returned `-22` before copy or register access. Both entire prefilled output buffers were still untouched on each refusal. [A separate check of copied CODE](ORDERING.json) found the original RX publication hook, both fences, intervening owner store and exact continuation intact in all three loader views; these are not instruction observations from W24's distinct band transmit service.

## Service evidence

- [29 paired normal calls](SERVICE.json) used checked loader bytes and a real RV32 call to the public entry. Every ordered external access, helper call/return and final storage region matched. Fifteen also passed a separate whole-memory and ordered-store oracle. The stack address of the band-result byte differs between builds; access to that live byte, including its value and width, is explicitly checked. Only the read-only hart identity input is modeled; no helper return is fabricated.
- The service publishes the most recently selected outgoing band once per batch, with the total successes for the batch. That is not one publication per band. Nineteen mixed-band successes produced `(band 0,8), (band 1,8), (band 1,3)`. A refusal on attempt eight published seven.
- A nonzero budget clamps at 128. Zero does **not** suppress the first attempt: with 131 available records, all 131 were processed before the empty descriptor. With a high unsigned nonzero budget, the same service stopped after 128. With no input and budget zero it returned zero.
- The empty-input flag value 1, unlike 0 or 2, calls native `0x8400bad6` with 150. It wrote 149 down to 0 to one local stack word and returned. It is a software delay, not a device acknowledgement or statistics write. The [independent projections](PROJECTIONS.json) compare budget, grouping, cursor state and delay to the actual histories.
- [Eight paired ownership observations](PREFIX.json): on both bands the input slot was already rearmed and the ID cursor advanced when stopping before a current/next status load. Stopping before the first owner readback showed the TXWI and ownership store but no band-index publication. In a separate explicit single-delayed-echo model, both images performed one 10,000-store loop, issued two owner stores and published once. The stopped loads did not retire.
- [Independent checks](WORK_CHECKS.json) compared whole images, real helper links and stack frames, observed guest instruction counts, reset observations and the static caller evidence. The mixed-eight invocation took 1,938 guest instruction visits on W23 and 1,929 on W24; the refusal-on-eighth case went from 1,770 to 1,783. These are path-specific observations, not cycle timings or a throughput claim.

## What reset proves

[Two fresh loader-published resets](BOOT.json) reproduced 2,048 startup ID allocations, 8,192 descriptor effects, the full L2 digest, the inherited 6,144 lock-port accesses and all eight parked contexts. Neither entered the public service, selector, or C body. The historical [339-exchange selected replay](../2026-12-05-npu-band-handoff/CONTROL_OWNER.json) is a negative baseline, not a W24 traffic test.

The [independent production rebuild](PRODUCTION.json) retained the selected CODE/DATA/manifest and all 23 component ELFs; the 25 linked-image tests passed. No board, flash, radio READY, generation-matched engine retirement, physical IRQ or client traffic is claimed. The pending TX buffers were not reclaimed.

All [12 direct OpenAI API workers](WORKERS.json) used `gpt-6.2-sol` at `max` and finished. The [network-isolated qualification](QUALIFIED.json) ran 309 tests without skips, including tests against actual loader bytes and ELF files. The receipts contain 227 complete responses with returned model evidence. Two HTTP headers followed by a connection reset were not counted. The [local integration record](INTEGRATIONS.json) and [retained source record](RETAINED_FILES.json) explain how the original synthetic ELF tests kept their own baseline verifier without weakening W24's pinned image checks.

## Reproduction

Use the same canonical WSL checkout, private W23 checked inputs and pinned compiler as the parent. Neither API access nor a board is needed to repeat the CPU and loader tests. From the repository root:

```sh
repo=$(git rev-parse --show-toplevel)
export PYTHONPATH="$repo/tools:$repo/tests:$repo/tests/npu:$repo/.local/npu-reset/python-lib"
cd "$repo/research/checkpoints/2026-12-05-npu-outer-service"
python3 -B outer_pair.py --export "$XDG_RUNTIME_DIR/w1700k-outer-service-24"
python3 -B loader_replay.py --export "$XDG_RUNTIME_DIR/w1700k-outer-service-24/loader-review"
python3 -B outer_run.py
python3 -B outer_prefix.py
python3 -B outer_boot.py
python3 -B evidence.py production
python3 -B evidence.py ordering
python3 -B projections.py
python3 -B worker_checks.py
python3 -B workers_qa.py qa
```

Use `--export` only for a new private directory; omit it to compare existing receipts. `evidence.py linked --bundle PATH` verifies a private REA/Ghidra bundle for the pinned ELF. The [portable tests](../../../tests/test_npu_outer_service.py) can be run without any exported firmware or API key. Direct API [worker receipts](WORKERS.json) and [local qualification](QUALIFIED.json) are separate from hardware or production evidence.
