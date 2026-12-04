# Primary RX real-service check

These files belong to worker 04. The C implementation, assembly defer helper, checked-loader build, and immutable `PRIMARY_PAIR.json` come from the coordinator. This worker does not modify them or the earlier secondary-consumer admission. No firmware binaries are part of this proposal.

## Run

From the checkout with the three Python files together, run the pure tests with Python 3.10+:

```sh
python3 -B -m unittest discover -s "$WORKER" -p 'test_primary_rx_guest.py'
```

For checked integration use the checkout's normal checkpoint Python dependencies (the supplied `stage_views`, `stage_guest`, `rx_native` and their dependencies including RV32 Unicorn; for primary, also `primary_views`, `primary_build` and `many_fifo`). Make those modules importable via the checkout or `PYTHONPATH`. For cache-only runs use existing checked runtime publications, not raw CODE/DATA. Reproducing a publication without a cache uses the checkpoint builders and their existing Clang/LLD, ELF, image and checked-loader prerequisites. No firmware selection or installation is involved.

```sh
# Original selected, reader and secondary-consumer controls, plus their budget test
PRIMARY_RX_VIEWS="$STAGE_CACHE" \
  python3 -B -m unittest discover -s "$WORKER" -p 'test_primary_rx_guest.py'

# Retain the three controls and also check the revised primary source publication
PRIMARY_RX_VIEWS="$STAGE_CACHE" PRIMARY_RX_PRIMARY_VIEWS="$PRIMARY_CACHE" \
  python3 -B -m unittest discover -s "$WORKER" -p 'test_primary_rx_guest.py'

# Focused examples (one JSON row per requested view/lane/case)
python3 -B "$WORKER/primary_rx_guest.py" --views "$STAGE_CACHE" --pair selected --lane 0 --case retry
python3 -B "$WORKER/primary_rx_guest.py" --views "$STAGE_CACHE" --primary-views "$PRIMARY_CACHE" --pair primary --case busy
```

`--views` takes the `stage_views` cache (`{selected,reader,consumer}/{CODE,DATA}`); `--primary-views` takes the `primary_views` cache (`{selected,primary}/{CODE,DATA}`). Without cache paths the corresponding `inputs()` can reproduce publications: primary is requested either by `--pair primary` or by supplying its cache. `--pair all` uses all supplied views. `--case matrix` is `ok,busy,empty,retry,held`; `budget` is opt-in. The import interface is `qualify(stage_views.inputs(...), primary=primary_views.inputs(...), pairs=..., lanes=..., cases=...)`, with `primary` optional. A primary pair is checked through the trusted local receipt and compared with the checked staged parent outside the one detour and linked body. The linked body must contain the actual edge to the selected defer site; the old stock-like source is not admitted on the strength of an empty test.

## Assertions and limits

- Selected lane 0 returns on a two-ahead refusal without a free, counter `+6c` or `+14`, cursor store, or any FIFO clear. Lane 1 still retires its own refused record. Both see the real scheduler's nonzero word, `+8c`/`+ec`, and wrapped producer pulse. A distinct lane-0 retry first retires a successful sibling, confirms the next record is still owned, then changes only the synthetic host's lookahead bit and invokes the same public entry once more. Lane 1's second invocation consumes the *next* record, not its retired refusal.
- The guest checks actual call bytes and executed links (including the register/stack ABI), publisher fences, GDMA data and idle-before-owner ordering, counter addresses/widths/values, buffer guards, free-list/semaphore effects, owner-last FIFO clearing, inactive-lane and secondary snapshots, cursor wrap and the 256/1 budgets. Separate direct native selected scheduler calls determine the real writer pages for `+34`/`+38`; `+18` comes from the shared free stats pointer. No helper result is injected.
- For lane-0 defer the guest traces the selected site, actual tail, and original epilogue instructions, checks the 80-byte frame and its saved slots, and validates the restored stack/registers and actual continuation. Source scheduler and free caller links come from packed RV32 instructions, not the native worker's link addresses.
- `held` intentionally stops inside the device model's active-copy window after the first post-completion poll. It requires an entered but **unreturned** scheduler, no publish/retire, and unchanged host data and primary ownership. A normal emulator fault or instruction timeout does not count as returned busy or as this cut.

Source observations come from the selected defer note, RV32 scheduler/free/primary listings, host counter trace, and the existing guest/device fixture. The updated tests have not been executed here. They exercise isolated routines with well-formed synthetic one-fragment records, not a reset/cold path, admission, an IRQ path, a physical device, or hardware timing.
