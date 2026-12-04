# Public primary RX fixture

Keep `primary_rx_guest.py`, `primary_rx_cases.py`, and `test_primary_rx_guest.py` together. Requires Python 3.10+, the checkout's Unicorn/RV32 dependencies, the existing `2026-12-04-npu-stage-consumer` checkpoint and its dependencies/manifests. From outside the checkout put that checkpoint on `PYTHONPATH`:

```sh
export PYTHONPATH="$REPO/research/checkpoints/2026-12-04-npu-stage-consumer${PYTHONPATH:+:$PYTHONPATH}"
python3 primary_rx_guest.py --views "$CHECKED_VIEWS"
python3 primary_rx_guest.py --views "$CHECKED_VIEWS" --pair consumer --lane 1 --empty
python3 primary_rx_guest.py --views "$CHECKED_VIEWS" --pair consumer --case budget
python3 -m unittest -v test_primary_rx_guest
PRIMARY_RX_VIEWS="$CHECKED_VIEWS" python3 -m unittest -v test_primary_rx_guest
```

`--views` takes the `stage_views` cache layout: `selected/{CODE,DATA}`, `reader/{CODE,DATA}`, and `consumer/{CODE,DATA}`, all loader-copied/published and hash-checked even when a single pair is selected. Without `--views`, the supplied `stage_views.inputs()` obtains and verifies the views using its existing offline checked loader recipe. No raw pair is accepted. `qualify(views, *, pairs=None, lanes=(0, 1), cases=('ok', 'busy', 'empty'))` is the import interface. The CLI emits one JSON row per passing case; errors are fatal. `--case empty` is equivalent to `--empty`.

Each run calls `0x8400a3f6(lane)` once on a fresh `stage_guest.Consumer`. It provisions two valid, distinct records at primary slots 511 and 0 for normal nonempty cases. Lane 0 handles both and then observes an unowned slot; lane 1 handles only the first, leaving slot 0 owned. Empty input observes one unowned byte and no publication/free/accounting. The optional budget case offers 257 records against a busy host ring and verifies the 256/1 boundaries without reusing source IDs.

* Success executes the native scheduler, writer, GDMA driver, and free helper, checks both fences and publish-after-idle, then checks the bytes, descriptor, and advancing host producer. The worker's `+0x24`, scheduler's `+0x8c`, worker's `+0x30`, and worker's `+0x14` increment per record.
* Returned busy requires the scheduler's own busy `ret` and `0xffffffff` at the worker continuation. It writes the previous producer then the original producer, with no writer or GDMA launch. Both lanes still free and clear the record. Per record the stores increment `+0x24`, `+0x8c`, `+0xec`, `+0x6c`, and `+0x14`. This intentionally does not copy the older lane-0 retention expectation from s6.
* Counter assertions compare exact 32-bit stores and all three initialized pages. Cleanup checks the precise store widths/order, cursor wrap, source free-list wrap, and the untouched lane and secondary queue. No secondary consumer, producer, or initializer is called.

**Isolation:** s5's initializer assertions establish the lane-1 SRAM pointer, not the live lane-0 allocation; its descriptor hook also assumes a staging publication into host ring 0. This fixture uses an explicit lane-0 backing at `0x3e8a6000` in the pre-mapped SRAM and a lane-aware observer. It does not set READY or the scheduler cache-refresh flag. The actual loaded helper instructions are not replaced; only the existing emulated peripherals/hart-ID service are used. This is not a cold boot or a device observation. No tests were executed in preparing this proposal.
