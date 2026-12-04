# Two-band transmit handoff through the checked loader

The experimental pair now runs reconstructed C for two things the original RX service does: build an outgoing band transmit record and publish the band cursor. This is a host-adapter RX-to-band-TX path, not the Linux receive path or proof that a radio sent a packet. Production TX7, both selected RX ordering fences, and the startup admission checks are unchanged. No hardware was contacted.

## What is in the images

| Experimental change | Checked size and placement | Evidence |
| --- | --- | --- |
| Original TXWI field packing | 94 + 8 bytes reproduced at the original addresses, including the compressed branch and rejoin. These bytes did not change in either image. | [Sections and source hashes](PAIR.json) |
| C band cursor publisher | 48 executable bytes; the native RX service calls it at its batch and tail sites, preserving both return addresses. It stores the current unsigned 16-bit software cursor into the selected band port, not the caller's credit count. | [Publisher pair and loader](PAIR.json) |
| C forwarder | 514 executable bytes and 56 bytes of read-only constants. The third ordinary service call selects it; its real link remains `0x84009eba`. The outer service and its runtime ID pop still execute their native routines. | [Full pair and loader](FULL_PAIR.json) |
| C outer RX service | 522 bytes, built at a separate test address, **not linked into either pair**. Both implementations called the real helpers in 15 schedules and matched ordered external effects, final memory, and return values. The address of a private stack byte differs between implementations. | [Standalone differential](OUTER.json) |

The two experimental CODE hashes are `58deefd7` (publisher only) and `55b5e9ad` (publisher plus forwarder). Starting from the [W22 buffer pair](../2026-12-05-npu-buffer-ownership/REPORT.md), each matched CODE/DATA pair passed the actual Linux loader twice. Each rejected five cross-paired or corrupt inputs before either copy or device I/O. Independent layout checks rejected 13 and 11 rehashed changes respectively. [Two Ghidra ELF analyses and a byte-level composition check](LINKED.json) agree with the linked ranges and the selected production manifest. The [production rebuild](PRODUCTION.json) matched the raw CODE, DATA, manifest and all 23 component ELFs; all 25 linked-image tests passed.

## What executed

- [12 ordinary service schedules](SERVICE.json) ran on each of W22, publisher-only and full C. They cover both source rings and transmit bands, wrap, zero/no-free input, 7/8/9/16 records, refusals on or after a batch, and the 128-record budget cap. Calls and returns, ordered bus effects, TXWI fields, both ring images and canaries matched. When the eighth item was refused, only seven were published.
- [14 availability and readback schedules](WAITS.json) ran on all three as well. An unavailable current/next slot leaves the input descriptor rearmed but its software cursor unchanged and the TX record untouched. At pending ownership readback the TX record and owner store already exist, but no band index was published. Delayed availability exercises the native countdowns; the prompt readback retry has two ownership stores and only one completed handoff. All storage and availability changes are scoped emulator fixtures.
- An [independent chronology check](CHRONOLOGY.json) tied all 12 native histories to the matching three-image effect digests. Native instruction PCs are not attributed to the compiled C. Matching ownership readbacks are CPU observations, not peer retirement.
- [Three fresh loader-published resets](BOOT.json) matched 2,048 real startup ID allocations, 8,192 descriptor effects, 6,144 lock-port accesses and the inherited L2 state. Hart 2 entered the [selected startup gate](ADMISSION.json) once and parked. None reached the outer RX service, forwarder or publisher from reset.
- The [full selected-owner replay](CONTROL_OWNER.json) matched all 339 request/reply exchanges. Hart 2 entered its startup gate in the interval after exchange 9. Its enable byte changed after 333; the shared selected mode and service changed after 338; hart 2's own mode changed after 339. The start word stayed zero. At the end all eight harts were parked, none ready or drained, nothing released. Hooks were suspended in the accelerated RRO slices; no service entry was observed in the covered intervals.
- For the [separate copy-service check](COPY.json) both bands entered only through the normal callable service. The empty fixture returned with the ABI intact; the selected-image fixture stopped before the checked target executed, and the retail fixture before any DONE value was supplied. Worker call edges were decoded only. No IRQ, copy completion or peer retirement was manufactured.

## Independent workers

[12 direct OpenAI Responses API workers](WORKERS.json), all `gpt-6.2-sol` at `max`, delivered the forwarder, outer service, publisher identity, image composition, writer execution, batching oracle, cold admission, separate copy predecessor, evidence classification, field codec, event chronology, and reconstruction accounting. [Qualification](QUALIFIED.json): 125 Python tests, no skips, plus three hosted C test binaries and RV32 builds. [Integration differences](INTEGRATIONS.json) record both hashes where local verification required changing a submission. An optional hardware ring-binding expansion was declined by the API. It was not retried, rerouted, integrated or counted as a result.

## Reproduction

Use the same pinned offline inputs, checked loader, private W22 exports and toolchain as the parent checkpoint. From the canonical WSL checkout, export to **new** per-user runtime directories on the first build; when already populated, omit `--export`:

```sh
repo=$(git rev-parse --show-toplevel)
export PYTHONPATH="$repo/tools:$repo/tests:$repo/tests/npu:$repo/.local/npu-reset/python-lib"
cd "$repo/research/checkpoints/2026-12-05-npu-band-handoff"
python3 -B handoff_pair.py --export "$XDG_RUNTIME_DIR/w1700k-band-handoff-23"
python3 -B forward_pair.py --export "$XDG_RUNTIME_DIR/w1700k-band-forward-23"
python3 -B service_run.py
python3 -B waiting.py
python3 -B chronology_capture.py
python3 -B band_boot.py
python3 -B band_owner.py
python3 -B evidence.py production
python3 -B evidence.py outer
python3 -B evidence.py copy
python3 -B evidence.py admission
python3 -B band_workers.py qa
```

`evidence.py linked --bundle PUBLISHER_BUNDLE FORWARD_BUNDLE` checks the two private REA/Ghidra reports against these linked ELFs. The repository regressions in [test_npu_band_handoff.py](../../../tests/test_npu_band_handoff.py) also run without the private images. The CODE/DATA exports, device backups, API credentials, private work logs and binaries are not part of this checkpoint.

The next source-integration candidate is the independently compiled outer service. Natural startup admission, device-originated completion and IRQ, generation-matched retirement, physical boot and real-client traffic remain open. This checkpoint establishes neither a firmware-equivalence percentage nor permission to reuse pending TX storage.
