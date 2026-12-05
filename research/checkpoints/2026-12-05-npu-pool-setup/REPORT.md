# Cold pool setup and observed worker dispatch

In the W28 experimental firmware pair, the ordinary public builder executes both the earlier W26 fill functions and the new C that publishes the fixed fields. W27 and W28 matched on **73,743 ordered pool-data stores**: 73,728 halfwords in the three fills plus 15 fixed descriptor, pointer and cursor stores. Private stack traffic is not part of that count. The three getters, the resident wait and the original caller return still execute at their original addresses.

The [candidate CODE](PAIR.json) is `7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c`. Its direct parent is [W27](../2026-12-05-npu-secondary-return/REPORT.md), not the production comparator.

## Source and loader

- The same [stationary assembly](../../../firmware/npu/pool-setup/stationary.S) builds the complete 66-byte public descriptor initializer and the complete 212-byte pool builder. Its stock variant reproduces the original loaded sections; its W27 variant includes exactly the three existing W26 fill redirects; its W28 variant also includes six new four-byte jumps. Nothing in the gap between the functions is replaced. [Independent assembly](SOURCE.json) confirms the leaf's 21 instructions and the original builder's 69 instruction boundaries.
- [Four C routines](../../../firmware/npu/pool-setup/setup.c) occupy 82 bytes; six conservative continuation adapters occupy 952 bytes. Of the 998 actually changed CODE bytes, 24 are stationary and 974 are in the new region. Only the embedded CODE hash changes in raw DATA. Twenty-six rehashed invalid changes were rejected. The original candidate window intersected an existing packet component; the final reservation does not, and the [complete earlier component bytes](ORDERING.json) are unchanged.
- [Ghidra results](LINKED.json) cover all four C routines and six full adapters. The public-entry analyses end at the no-link dispatch after four and six bytes respectively. Those truncated reachable ranges are **not** the sizes of the assembled stationary functions.
- [Linux loader](LOADER.json) and [independent pre/post capture](LOADER_OBS.json): W28 twice and W27 once succeeded. All five incorrect or damaged pairs returned `-22` without copying or register I/O and kept both prefilled destination buffers unchanged. A passive host debugger captured before and after data separately from the standard leak-checked run. The worker verified 48 actual binary snapshots and eight original measurement sidecars. Both existing RX publication fences remain in copied CODE. The [production comparison](PRODUCTION.json) reproduced 23 component ELFs and passed all 25 linked-image checks.

## What cold boot did

1. Hart 0 entered the real public builder. The candidate called the fixed-setup C five times: initialize four descriptor pairs, publish the secondary pointer, clear its two cursors, publish the regular pointer, and publish the final pointer and clear the regular cursors. The separately callable public descriptor initializer had **zero** visits on both cold resets. The [phase observations](BOOT.json) bind every fixed store to its actual instruction, width, and native getter or constant. At all five original continuations, all 32 architectural registers matched the predecessor and the [independent original-instruction model](PHASES.json).
2. The [resident-pointer timeline](WAIT.json) distinguishes a guest store from a wait. The builder first read zero. An actual RV32 store inside the known software bootstrap callback at `0x8400e30e` then published a nonzero value. The real delay routine was subsequently entered with argument 100; the next builder read returned that same value. The delay did not create the first nonzero publication. Values are compared by equality/digest here; no physical endpoint or DMA completion is inferred.
3. Hart 3 fetched 23 instructions in its original worker; hart 5 fetched 20. Each executed its genuine incoming call, then an existing no-link jump from the native worker into a selected startup helper. Each target was observed on the same hart. Both harts subsequently showed two call-site observations and two matching target-block arrivals at the shared helper, one visit to the inner caller link, and **no visit to the original worker caller link**. A target block arrival does not imply that both calls returned. [Ordered replay](CHRONOLOGY.json) separates the outer call, jump, inner call, target and link. Neither worker issued a secondary ID or called either public secondary operation in these cold runs. Registration, device readiness and physical liveness were not measured.
4. The earlier 2,048 regular startup allocations, 8,192 descriptor effects, four capacity observations, 2,048 reads of the 28,672 limit, and all eight parked harts matched W26/W27. The cold trace is an emulator result, not a board test.

The independent chronological replay observed the guest return instruction and the matching inner link *after the first call*. The second call was seen at its target with no later return in the observation window. There was also a target block observation with no corresponding new call, which is kept separate from the two caller-issued transfers. The complete pre-existing W28 reset record was reproduced before accepting this extra timeline.

## Independent public calls

The observed cold path began with a zero resident pointer. No alternative timing was manufactured to make the first read nonzero.

[Standalone test](LEAF.json): six real public returns per image across four unused-SRAM fixtures. Each invocation performed all eight ordered word stores, including when the old values already matched. Sixteen passive stop-before-store checkpoints matched prefixes of completed runs from identical initial bytes. The pointer, cursor, and producer paths were not invoked by this leaf. Its return restores the full original register result, not only the callee-saved ABI.

[First-use composition](COMPOSE.json): twelve complete three-call programs per image ran the standalone setup followed by secondary and regular CPU-held ID returns in both orders, on harts 0, 2 and 7 with two placements. No host write occurred between calls. At every return, full non-stack region contents matched a separate model. Setup ran before the first acquire. The two orders agreed immediately after setup and at final state, and differed after the first producer as expected. Descriptor initialization is not an acquisition or evidence that a live pool can be reset. Only read-only hart identity was modeled on the nonzero fixture harts.

## Worker evidence

The direct API returned 225 completed responses and one incomplete response that was resumed, for 226 confirmed responses across the twelve assignments. All 12 final submissions passed **202** sandboxed tests with **zero skips**. The original, child and shipping artifacts were checked separately; all twelve actual-input validators passed.

[Twelve independent direct API workers](WORKERS.json) used `gpt-6.2-sol` at reasoning `max`. The hart-5 assignment resumed after an incomplete API response. Final [qualification tests](QUALIFIED.json) and [actual-input verifier results](CHECKS.json) distinguish the production comparator, W27 and W28, stationary reference and deployed ELF, and the short RX fence sequence from the complete selected implementation. Proposals under `workers/` are not separate firmware selections.

## Reproduction

The full repository suite passed 667 tests, including 11 portable W28 regressions. The previous W27 cold comparator was rerun and reproduced its existing receipt.

Use the existing WSL toolchain, pinned parent inputs, and the private XDG runtime directory. Export switches create the private evidence; omit them once those destinations already exist. Do not publish the exports.

```sh
repo=$(git rev-parse --show-toplevel)
export PYTHONPATH="$repo/tools:$repo/tests:$repo/tests/npu:$repo/.local/npu-reset/python-lib"
cd "$repo/research/checkpoints/2026-12-05-npu-pool-setup"
python3 -B setup_pair.py --export
python3 -B setup_evidence.py source --export
python3 -B setup_evidence.py loader --export
python3 -B setup_evidence.py prepost --export
python3 -B leaf_run.py
python3 -B composition.py
python3 -B setup_boot.py --export
python3 -B phase_proof.py phases
python3 -B phase_proof.py wait
python3 -B chronology.py
python3 -B setup_evidence.py ordering
python3 -B setup_evidence.py production
python3 -B setup_workers.py qa
python3 -B actual_checks.py
```

`setup_evidence.py linked --bundle PATH` verifies the private REA/Ghidra bundle. The [portable regression tests](../../../tests/test_npu_pool_setup.py) do not require private images. Source lock, production TX7, deployed FIT, recovery assets and hardware state are unchanged.
