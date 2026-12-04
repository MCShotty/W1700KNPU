# Offline RX singleton differential

`singleton_schedules.run(selected_pair, reader_pair)` takes the first and third `(CODE bytes, DATA bytes)` pairs from `reader_build.published`, not the intermediate ingress-only pair. Each case starts a fresh `reader_guest.Reader` and invokes `0x8400c284` through `Guest.call` in indication phase on hart 0. The observers leave its checked cache and semaphore models intact. A failed assertion raises instead of producing a partial success.

```sh
CK=/path/to/checkout/research/checkpoints
PYTHONPATH="$CK/2026-12-04-rx-reader:$CK/2026-12-04-rx-staging-ingress:$CK/2026-12-04-npu-api-workers${PYTHONPATH:+:$PYTHONPATH}" \
  python -m unittest -v test_singleton_schedules
```

The proposed tests obtain the pairs in a fresh temporary build directory. This revision has not been run here.

- Special `0x400` unmarked, station with gate byte 1, and station marks `0x1`/`0x2` at gate 0 all take the **group-1 primary FIFO**: total and segment are equal. The gate is a normal mapped byte read by native code in both images; only the isolated input differs. The 512-entry FIFO uses 12-byte records, the `DATA+0x390a` 16-bit cursor, and the byte owner at `+10`. The success case wraps `511 -> 0` and releases semaphore 32 after publication. The occupied primary control leaves the slot and cursor unchanged; it releases semaphore 32 before updating `+0x1c`, returns busy from enqueue, then runs the real source-free helper and updates `+0x20`. The segmented FIFO is a guard, not a singleton destination.
- The fixture binds distinct mapped pages to `DATA+0x1f18` (RX, primary `+0x18`/`+0x1c`, marks `+0x150`, drops `+0x20`), `DATA+0x1f04` (alternate polls `+0x110`, publications `+0x134`), and `DATA+0x1f08` (block credits `+0x40`). The native loads and 32-bit increments are measured, with seeded carries/overflows and guards against writes to unrelated queues or counters.
- Unmarked station at gate 0 uses the alternate 16-byte FIFO. It must load a 32-bit `0xfe` owner, execute `fence iorw,iorw`, write 32-bit ID at `+4` and metadata at `+8`, execute the second fence, then write 32-bit owner `4` at `+0`. The selected `0x8400c96c` detour executes fences at `0x84054000` and `0x8405400c`; the reader executes its own instructions in `rxr_singleton`. The native store tape includes the `2047 -> 0` cursor wrap.
- `alt-release-wrap` starts occupied. Only after the third observed occupied load and committed native retry increment does **`synthetic_alt_slot_availability`** change the isolated owner word (`4 -> 0xfe`, read back). Native code still runs its countdown and must observe `0xfe` before publishing. `alt-held` starts with the same occupied input, with no stimulus, and stops inside the wait at an 8,192-instruction budget. Both check the full pre-release interval for absence of FIFO publication, source free, address invalidation, block recycle, ACK, and downstream activity. The source metadata and retry-accounting stores are expected.

## Result schema: `rx-singleton-schedules/2`

- `physical: false`; `images.{selected,reader}.{code_sha256,data_sha256}`; `primary_index: 511`.
- `cases.<name>.input`: `name`, `route`, `gate`, `mark`, `mode`, `alt_head`. `common`: public `ret` (`0` or `null` for budget-held); ordered `tape`; `free_io` (ordered observations nested between the `free` call and return); fixture `sem` (`[action,hart,bit]`); `cache_discard` operands; final `source_meta` and `primary_*`, `alt_*`, `stage_*` cursors and slot bytes (slots are hex).
- Tape rows: `["r"|"w",address,width,value]`, `["discard",operand]`, `["helper",name,pc,arg0]`, `["call",name,args]`, `["ret",name,result?]`, `["fence",opcode]`, or `["synthetic_alt_slot_availability",address,4,old,new]`. Reads in the semaphore aperture show the native bus access and the supplied fixture response. The held common tape stops after the shared first three complete polls; the entire slice is checked separately before normalization.
- `cases.<name>.{selected,reader}`: `entries`, `pc`, `budget`, `code_hooks`, `singleton_pc`, `detour` (`[hook,pc]`), `fences` (`[tape_index,hook,pc,width,opcode]`), `loads` (`[preceding_tape_length,address,width,value]`), `alt_owner_loads` (`[hook,width,value]`), `busy_stores`, `busy_store_hooks`, `busy_counter`, `synthetic_release_hook` (`null` outside the release trial). Hook indices are ordering evidence, not hardware timings.

This is decoder-only validation on mapped test buffers. It does not set block readiness, host READY, or a production flag; it does not establish device readiness, IRQ assertion, a drain, client receipt, or retirement of a held mapping.
