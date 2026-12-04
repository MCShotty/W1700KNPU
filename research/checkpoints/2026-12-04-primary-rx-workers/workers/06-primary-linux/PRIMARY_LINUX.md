# Offline primary RX → r7 Linux singleton verifier

## Run

```sh
# From this proposal directory; no checkpoint imports needed for pure tests:
python3 -m unittest -v test_primary_linux

# With the existing coordinator checkpoint import paths and build environment:
python3 primary_linux.py --cache /path/to/checked-loader-cache > primary-linux.json
# Omit --cache to use stage_views.inputs()'s checked-loader construction.
```

Python 3.10+, with Unicorn (RV32, ARM64), pyelftools and the existing project cross-build prerequisites for the executable. Put the `2026-12-04-npu-stage-consumer` and `2026-12-04-npu-api-workers` checkpoint directories and the supplied helpers' transitive module directories on `PYTHONPATH`. Use the same prepared r7 tree/toolchain as `many_linux.Host`; it expects the prepared mt7996 `.init.o.cmd`, AArch64 linker, and matching `vmlinux` with symbols. No package downloads, extra binaries to distribute, device access or firmware installation are part of this verifier.

The cache layout is `selected/{CODE,DATA}`, `reader/{CODE,DATA}`, `consumer/{CODE,DATA}`. All three identities are authenticated by `stage_views`; these must be loader-copied CODE and **published live DATA**, never raw DATA or a new pair. The default two executed views are **selected and consumer**. `--baseline reader` compares the intermediate authenticated reader view with consumer instead. Import interface: `primary_linux.verify(cache=None, baseline='selected')` raises on mismatches and returns a JSON-compatible report on success. There is no interface to load a completed descriptor into the executable.

## Witness

* Each view runs two well-formed, deliberately synthetic 96-byte buffers (32-byte RXD plus 64 Ethernet bytes without FCS), each at host positions 37 and 511. Lane 0's **primary** 512×12 FIFO uses independent position 73. The first real call to `0x8400a3f6` sees owner clear. The fixture then sets only byte +10 bit 0 on the prepared source record and calls the same public entry. It checks the native owner load, nine scheduler arguments including the stack word, return at `0x8400a574`, source free and actual 4/4/2/1/1-byte teardown stores. It does not run the indication producer or staged consumer.
* The fixture supplies an unowned host ring with only the target destination pointer posted. It captures the entire selected ring, full destination page and producer index from emulated memory: baseline, early ACTIVE/DONE, immediately before the actual owner store (copy and metadata already visible), and at the real scheduler return. No fields of those cuts are normalized or regenerated for Linux. The checks require surrounding slots and guard bytes intact, metadata/fence/owner/fence/index ordering, and retirement only after the scheduler returns.
* Each replay uses a fresh instance of the same typed r7 posting state and **the captured ring/page bytes**. The unowned cuts must reach `mt76_npu_fill_rx_queue` **entry**, with only a ctrl load and no barrier, sync, skb allocation, callback or consumer credit. Protected queue/entry/ring/backing/SKB stores fail, and whole snapshots are compared. Two host-only controls reuse the published cut and change only `queued` or `entry.buf`; neither creates a different completed descriptor.
* The published/posted cut must execute ctrl → DMB → info, synchronize the intended host page, transfer one queue entry, and credit `0x30d18c` once. The indirect radio callback must receive the actual descriptor info. Native `skb_pull` must return the same page plus 32. At wrap, the selected firmware producer and Linux consumer both advance from 511 to 0 independently of the primary cursor. The positive stop is the **call into** `ieee80211_rx_list` from `mt76_rx_complete`, with the checked live SKB, not a successful poll return or mac80211 acceptance. `many_view` inspects its linear geometry and the actual Linux `skb_copy_bits`/memcpy bodies read all 64 Ethernet bytes back. A marker swap, incorrect page, truncated frame or changed readback guard fails. The observed bytes must differ between the two markers but not across views or start positions for the same marker.

## Imported code and boundaries

| Import | Evidence and use |
| --- | --- |
| `stage_views.inputs` / `check` / `NAMES` (s4; `stage_build` per s1) | Resolve and authenticate the complete loader tuple. The executable does not use the secondary `stage_guest.Consumer` entry or substitute its scheduler. |
| `many_fifo.r` (s5), `rx_native.Guest` (s8) | Reuse its import setup, RV32 mapping/GP/call trampoline, actual scheduler/writer/free observation and `Copies`/semaphore hooks. The subclass supplies a primary-specific FIFO and write watcher; `Many.prepare`, `Many.execute` and the 128-entry queue are not run. |
| `slow_rx.FIFO`, `FIFO_BASE`, `FIFO_CURSOR` (s9); instructions in s2 | Routine-local FIFO mappings and lane bindings. s9 provides the valid normal frame/descriptor precedent, not a host success injection. Counter/clear/return checks are tied to the s2 instructions, not its C decompilation. |
| `many_linux.Host`, its exported ARM64 constants, and its imported `sg_linux` / `radio` build (s6) | Build/load the supplied r7 driver, kernel helper slices and typed fixture; do not call the multi-fragment `Host.rx`. Use the existing `many_post(ops, head, 2, 1, 1)` typed short-post case; remove its one uncredited scratch entry and install the full native capture before polling. `sg_skb` initializes a single linear skb for the modeled allocator; `many_view` is a typed observer. The actual `skb_pull`, `skb_copy_bits`, `__memcpy` and `__pi_memcpy_generic` come from the native kernel regions. The verifier records the supplied builder identity and mapped symbol digests, not independent build pins absent from the catalogue. |
| s7 | Reference for the refill-entry stopping rule, expected rejected read cuts, queue/layout offsets and negative memory protection; not a run-time import. |

Modeled effects are limited to the routine-local seeds, RV32 hart/copy/semaphore services, host CPU DMA synchronization, allocation via the typed initializer and final regmap credit. Poll admission, slot consumption, callback, header parse, native pull, completion call site and byte traversal are executed. No firmware READY write, forced return from the host admission code, IRQ, refill/drain, TX path, cold execution, or real client traffic is tested. The ELF/helper ABI assumptions for **this singleton** and the provided unit tests were not executed in this proposal environment; run both commands in the coordinator checkout to obtain a verdict. The pure tests deliberately fabricate only oracle inputs and never call a consumer.
