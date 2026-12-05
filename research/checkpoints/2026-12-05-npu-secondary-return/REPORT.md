# Secondary RX ID return on the checked firmware pair

W27 implements the secondary pool's ordinary CPU-owned ID return at `0x84004d0e` in an experimental matched CODE/DATA pair. It does not replace the neighboring selected allocation path. Its direct parent is [W26](../2026-12-05-npu-pool-init/REPORT.md). The [candidate CODE](PAIR.json) is `6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71`.

## What changed

The [56-byte C function](../../../firmware/npu/secondary-return/put.c) reads the secondary table pointer, producer, total, and optional statistics pointer. It writes the held ID into the old producer slot, increments the total, optionally increments the statistic at `+0x18`, and returns the *unwrapped* next index. Unlike the regular producer, the secondary statistic precedes cursor publication. The existing native instructions apply the 16,384-entry wrap, restore the frame, publish the cursor with a halfword store at `0x84004d6e`, and tail-release to the real caller. A four-byte hook and 28-byte selector call C only after the existing native acquire has completed normally. The original continuation for other outcomes was preserved and checked statically; it was not exercised.

Two independent builds gave the same ELF. [Ghidra](LINKED.json) checked the hook, selector, C instructions and their true continuations. There are 82 actually changed CODE bytes; raw DATA changes only in its CODE digest. Eighteen rehashed changes outside the allowed contract were rejected. Independently assembled [stationary source](SOURCE.json) reproduced all 114 bytes and 39 instructions of the original public producer in both selected and W26 images. All 110 bytes outside the hook word remain unchanged in W27.

## Callers and cold boot

- [Call-site inventory](CALLERS.json): six direct calls to the separate public secondary pop and thirteen direct calls or tails to the public producer still have their listed operands in selected, W26 and W27 CODE. These are verified direct instructions from the named listing, not a complete call graph or a runtime reference count. Both prior redirects inside the secondary pop are unchanged.
- **Two positive public caller observations:** the actual enclosing routines at `0x8400bd96` and `0x8400bea8` saved their frames, read an ordinary caller-owned cursor, and executed their own JAL to the selected public pop. At indices 0, 17 and 1023, the guest-generated return links and stack deltas matched across all three published images. The observer stopped *before* the first callee instruction. No ID was issued, no guard outcome was established, and none of these prefixes was a cold-boot invocation.
- [Two fresh emulated cold resets](BOOT.json): hart 3 entered the enclosing routine at `0x8400e3fc`; hart 5 entered `0x8400cb0e`. Neither reached its secondary return call. All nineteen inventoried call sites, both public secondary operations and the new C body had zero cold visits. Both images matched W26's actual builder loops, full inherited cohort, capacity observations, 2,048 regular startup ID allocations, 8,192 downstream descriptor effects and eight parked harts. The observers did not write readiness, force the scheduler, or manufacture an interrupt.

## What actually ran

| Evidence | Observed result |
| --- | --- |
| [24 public producer cases](RETURN.json) | Real caller instructions; native acquire, hart-ID and tail-release; one compiled call per child invocation. All ordered non-stack reads and writes, memory regions and guards matched the parent and an independent queue model. Tested six hart identities, last/penultimate slots, last available room, and present/absent statistics. Hart 0 uses the native emulator CSR; only read-only identity is supplied on nonzero harts. |
| [12 passive cutpoints](PREFIX.json) and [matched completed controls](PREFIX_FULL.json) | For each image and each prefix, all preceding PC/address/width/value events are a strict prefix of a fresh completion from **identical initial bytes**. The stopped PC is the next real memory operation. This distinguishes a not-yet-read status from a failed acquisition, and statistics update from actual cursor publication. No stopped guest was resumed. |
| [12 two-pool programs](DUAL.json) | Both public producers returned in one guest without interstage host writes, in both orders. The first return changed only its own table. Both fully allocated tables had the same final state under either order; intermediate states differed. A physical handoff or a device-originated return is not inferred. |
| [Eight uninterrupted secondary programs](SERIES.json) | 608 real public returns **per image**. Each program started with an explicit inventory of unique CPU-held IDs and enough space. All 608 guest returns, ordered accesses, and per-call cursor/counter/statistic results matched the native parent. Each program wrapped once and ended with every one of the 16,384 IDs present exactly once; one is held back, leaving 16,383 readable. No pop or device event was fabricated to fill the pool. |
| [Normal Linux loader](LOADER.json) and [passive host capture](LOADER_OBS.json) | Candidate twice and direct W26 parent once accepted. Five mismatched or damaged pairs returned `-22` before copying or register I/O and left both destination buffers byte-identical. A separate host-debugger run captured 48 actual binary inputs, before-buffers and after-buffers, with guards, plus eight independently measured sidecars. The traced run disables leak detection for ptrace; the separate untraced run retains it. |
| [Ordering](ORDERING.json) and [independent production rebuild](PRODUCTION.json) | Both RX publication fences and their intervening owner store are still in copied CODE. W25's regular return and W26's pool builder sections are unchanged. Production rebuilt all 23 component ELFs and passed all 25 linked-image tests. Production selection, FIT, physical boot and traffic evidence are unchanged. |

## Subagent evidence

All 12 final submissions passed 167 qualification tests with zero skips. The receipt chain records 206 confirmed direct API responses. An initial loader checker treated the measured ten-counter sidecar as if it also contained buffer hashes. The same worker corrected it and added a mismatched-counter regression. The final adapter independently checks both record types, all 48 buffers, and all eight sidecars.

Twelve distinct direct OpenAI Responses API workers used `gpt-6.2-sol` at reasoning `max` with the existing credential. See [confirmed API responses and final source hashes](WORKERS.json), [sandboxed tests](QUALIFIED.json), and [checks on actual inputs](CHECKS.json). Their assignments covered the image contract, stationary reconstruction, ordered effects, callers, C source, public locks, token ownership, interrupted prefixes, cold parity, checked loader, isolation, and two-pool continuity. Worker proposals are not independent firmware selections. [Hashes of the private measured histories](HISTORIES.json) cover all 48 single/partial/two-pool scenarios and 59 distinct full memory buffers. Raw firmware, API requests, and debugger or guest memory snapshots are not published.

## Reproduction

The full repository suite passed 656 tests, including ten [portable W27 regressions](../../../tests/test_npu_secondary_return.py).

Use the canonical WSL checkout with the existing pinned inputs. Exports require fresh private destinations; omit `--export` for repeat comparisons after prerequisites exist.

```sh
repo=$(git rev-parse --show-toplevel)
export PYTHONPATH="$repo/tools:$repo/tests:$repo/tests/npu:$repo/.local/npu-reset/python-lib"
cd "$repo/research/checkpoints/2026-12-05-npu-secondary-return"
python3 -B secondary_pair.py --export
python3 -B secondary_evidence.py reference --export
python3 -B secondary_evidence.py loader --export
python3 -B secondary_evidence.py prepost --export
python3 -B caller_edges.py
python3 -B secondary_cold.py
python3 -B secondary_run.py return
python3 -B secondary_run.py prefix
python3 -B secondary_run.py dual
python3 -B prefix_controls.py
python3 -B return_series.py
python3 -B review_inputs.py --export
python3 -B secondary_evidence.py ordering
python3 -B secondary_evidence.py production
python3 -B worker_checks.py qa
python3 -B actual_checks.py
```

`secondary_evidence.py linked --bundle PATH` validates the private Ghidra bundle for the actual ELF. [Portable repository checks](../../../tests/test_npu_secondary_return.py) run without private images. A CPU-held return, a call-site word, or a parked core is not evidence of a peripheral drain or hardware admission.
