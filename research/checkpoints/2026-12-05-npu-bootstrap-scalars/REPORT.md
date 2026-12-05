# W30: scalar bootstrap setters and the real PCI caller

The selected Linux modules now reach the six ordinary bootstrap SETs from actual PCI probe entry on the checked W29 and W30 images. The companion probe returns; the primary constructs the radio, calls mt76 and obtains its provider object through the real native lookup. The provider sends six requests to one reset-started RV32 guest per image. W30 replaces five scalar operations with source-compiled C while leaving all four resource setters and the shipping selection unchanged.

## Firmware pair

[Pair construction](PAIR.json) independently rebuilds the W29 parent, original-form references and candidate. The full 26-byte unsupported-band notice and 100-byte Boolean setter are reconstructed in place. The [independent worker assembly](SOURCE.json) matches every original byte in the shipping comparator and direct parent. The canonical and independent reference ELF files have different file hashes and identical original function bytes. W30 changes five four-byte instructions in those stationary functions; the new island contains 216 adapter bytes and 28 C bytes. The actual whole-CODE difference is 225 bytes. Only the required CODE digest changes in raw DATA; 30 independently redigested structural controls were refused.

[Ghidra](LINKED.json) corroborates all ten functions. The band and force public entry follow-throughs end at their first outgoing jumps, after 6 and 10 bytes; the allocated stationary functions are still 26 and 100 bytes. All five adapters call their intended C function and rejoin at the original following instruction. The region was zero and unreserved in W29. [Ordering](ORDERING.json) preserves the selected hook and complete 16-byte RX publication sequence in shipping, W29 and W30, and all five preceding W25-W29 sets of source sections on both descendants.

[Checked Linux loader](LOADER.json) and [debugger captures](LOADER_OBS.json) agreed: W30 accepted twice, W29 once, and five mixed or damaged cases refused before either destination changed. The eight cases have 48 separate input/before/copied/published buffers and eight measured counter files. [Production](PRODUCTION.json) retains 23 components and 25 linked tests. W30 is experimental, not a replacement shipping pair.

## What executed

[Current Linux provenance](HOST.json) binds eight relevant functions to the four relocated modules. The [continuous paired PCI run](PCI.json) started with zeroed radio-private memory. The companion probe returned, then the primary called its MMIO probe and the native allocator. The allocator performed two observed primary-device pointer writes in the radio object. The primary PCI caller called mt76; mt76 called the native Airoha lookup. The lookup read the published provider object from the modeled platform device and returned it to mt76. DT parsing, platform-device lookup, device linking, and other kernel services are modeled. The provider function itself was not replaced.

[The supplemental host trace](OUTER_BOUNDARY.json) observed one read of the preinstalled session-operation slot, no write to that slot, and the actual register operand immediately before the indirect call. The receiver matched the published provider object. After the six commands, the real inner initialization returned zero; the caller took its normal success branch. Four further instructions prepared a BIND control call. Execution stopped **before the call instruction executed**. No BIND request or additional message was sent, the public session and primary PCI probe did not return, and no endpoint was activated. The original joined host and guest receipts and private register hashes were reproduced. The earlier [W29](../2026-12-05-npu-bootstrap-delivery/REPORT.md) started at the provider session; it could not establish the current PCI or native lookup boundaries.

[Guest observations](EFFECTS.json) matched all previous W29 callback events, registers, replies, table entries and wait chronology on both images. The band callback prepared the original diagnostic line and made the original no-link tail transfer. The force callback stored the low byte once, read it once before its diagnostic and twice after the diagnostic returned. The boot supplies zero and the argument was the original false literal. Arguments were sampled before the original logger transfer; backend entry and return links were separately observed. The logger itself is modeled; nothing here proves actual UART output. All 32 registers matched across the two images at both ends of the five scalar replacements, including the shared boundary between the last two reads.

[Four unchanged native resource functions](RESOURCES.json) have identical function bytes in all three images. Each of the four regular invocations wrote one word within its implementation on both experimental generations. The input and published word digests matched for three; TXcheck's published digest differed from its incoming word and matched the independently observed W29 resident value. Those are CPU-side field observations, not physical addresses or proof of hardware ownership.

[Standalone Boolean programs](SCALAR_CASES.json) exercise the actual public scalar functions in isolation. Three continuous programs per image made 18 public calls, including both supported values and repeated same-value writes, without external writes to the field between calls. They matched on access order, diagnostic arguments, full register results and adjacent RAM. Private stack usage can differ. Only the two functions and their adapters/C, immutable literal data, private stack/byte and a modeled logger are present; these programs have no mailbox or device. They do not claim that real boot sent a nonzero flag.

[Full nominal resets](BOOT.json) are a separate comparison using the earlier fixed producer, not a continuation of the paired PCI run. W29 and W30 matched 2,048 IDs, 2,048 limit reads, 8,192 descriptor events, setup/worker state and two closed-admission samples with all eight harts parked. Both retained W29's six reader visits. Only W30 made five additional scalar C calls. W29's default full-reset check remains separate and intact.

## Reproduction

[Twelve separate direct API assignments](WORKERS.json) used `gpt-6.2-sol` with reasoning `max`. The [worker tests](QUALIFIED.json) and [actual-input checks](CHECKS.json) are run locally in read-only, networkless sandboxes; the proposals are not independently deployable firmware images. Raw captures, API credentials and private worker receipts are not published.

The 12 assignments and their measured-data continuations produced 198 confirmed completed direct Responses API responses. All 158 worker tests passed without skips and all 12 independent actual-input routines returned successfully. The full repository suite passed 691 tests, including 13 portable W30 regressions. Corrections included distinguishing two byte-equivalent original-form code sections from their different ELF file identities, and reading predecessor section ranges from the pinned linker maps.

From the canonical WSL checkout with pinned private parent inputs:

```sh
repo=$(git rev-parse --show-toplevel)
export PYTHONPATH="$repo/tools:$repo/tests:$repo/tests/npu:$repo/.local/npu-reset/python-lib"
cd "$repo/research/checkpoints/2026-12-05-npu-bootstrap-scalars"
python3 -B scalar_pair.py --export
python3 -B scalar_evidence.py host --export
python3 -B scalar_evidence.py source --export
python3 -B scalar_evidence.py loader --export
python3 -B scalar_evidence.py prepost --export
python3 -B scalar_evidence.py ordering
python3 -B scalar_evidence.py production
python3 -B joint_scalars.py --export
python3 -B scalar_evidence.py resources
python3 -B outer_boundary.py
python3 -B scalar_cases.py
python3 -B scalar_cold.py
python3 -B scalar_workers.py qa
```

Use exports for fresh private destinations. Omit them when rechecking retained files. `scalar_evidence.py linked --bundle PATH` verifies the private Ghidra bundle; [portable tests](../../../tests/test_npu_bootstrap_scalars.py) do not require it. The W30 pair rebuilt to the same digest, and running W29's original `cold_parity.py` with its defaults reproduced the existing W29 receipt. Keep intensive emulator replays on separate cores or run them serially; instruction limits and architectural checks are unchanged.

Remaining: the four resource handlers' supported software bookkeeping and downstream use on the normal path, subsequent session lifecycle, device-originated ownership and retirement, real IRQ, natural admission, deployable FIT, board boot and bidirectional client qualification. Nothing was flashed.
