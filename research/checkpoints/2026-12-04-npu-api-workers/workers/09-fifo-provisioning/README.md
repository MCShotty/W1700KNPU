# FIFO provisioning and checked RX statistics

This is a freestanding C proposal, not a firmware patch or a substitute for the ownership gates. The I/O interface keeps guest addresses as `uint32_t`; a caller supplies purpose-checked backing and exact-width little-endian stores. There is no device adapter in this proposal. The explicit stores are reconstructed; effects inside the opaque `0x8400fab2` callee are not. Diagnostic logging is omitted.

## Static prefix at `0x8400d2d4`

| FIFO input | Effective band | Primary ID / pointer slot | Staged ID / pointer slot | Stats tail band |
|---|---|---|---|---|
| 0 | 0 | `0x102` / `0x3e902aa8` | `0x104` / `0x3e9045a0` | 0 |
| 1 or 2 | 1 | `0x103` / `0x3e901f48` | `0x105` / `0x3e904594` | 1 |

`s1:15–80,102–218`: four 16-bit resets are interleaved with the two 32-bit FIFO pointer publications. The native prefix reads the word at `0x3e9030fc`, calls `0x8400fab2(handle,1,1)` or `0x8400fab2(handle,1,2)`, and stores the uninterpreted result at `0x3e902ab0` or `0x3e902ce0`, respectively. Then it initializes primary, then staged. For other FIFO inputs native code can reach the loops using existing band-1 slots without provisioning them; this proposal refuses those inputs instead.

* Primary: 512 records, stride 12, extent `0x1800`, last record at `+0x17f4`. In order: word all-ones at `+0`, zero word at `+4`, zero halfword at `+8`, zero byte at `+11`, zero byte at `+10`.
* Staged: 128 records, stride 12, extent `0x600`, last record at `+0x5f4`. In order: word all-ones at `+0`, zero word at `+4`, zero byte at `+8`. Never write `+9..+11`, including in the last record.
* Next-index bounds are `511 -> 0` and `127 -> 0`. `rx_fifo_next` is a capacity helper, not a reconstruction of producer/consumer ordering. `s4:164–174,226–245` models a staged wrap and a separate 512-entry **host** slot/index wrap, not runtime primary queue behavior.

### What the loader establishes

`s3:63–91` selects the `0x100..0x180` table at `0x8401cf70`. The relevant rows have a little-endian `u16` key at `+0`, an unconsulted halfword at `+2`, and the returned `u32` address at `+4`. The stride is 8; key `0xffff` terminates. These are keyed addresses, not ordinal indices or sizes. The separate static branch rooted at `0x8401b20c` is not used. The proposal requires the terminator in the supplied slice and bounds-checks the two selected extents. Extents come from the stores in `s1`, not from a row length field.

`s4:15–20,148–160` explicitly checks lookup order `102,104,103,105` (hex) and band-1 primary `0x3e8a7858`, staged `0x3e8a9670` and both initialization images. No band-0 base values are in that assertion; read them from the loader slice, not an inferred relation between bands. The table does not establish backing, quiescence, or coherency. Return the row addresses unchanged. Input band `2` is a selector alias, not an address alias. The dual `BANK`/`BANK_NC` mapping in `s4:17,60–61` and its later DMA address transforms do not change FIFO provisioning. The I/O adapter must not treat aliases of one backing as independent approved spans, and core code does not guess a canonical alias by changing address bits.

## Dynamic tail at `0x8400a364`

| Direct entry band | Type | Native table arg | Pointer slot | Word count / bytes | Getter return PC / observed binding |
|---|---|---|---|---|---|
| 0 | `0x0a` | 1 | `0x3e901f04` | `0xfa` / `0x3e8` | `0x8400a3ae` / callback allocation |
| 1 | `0x09` | 1 | `0x3e901f18` | `0xfa` / `0x3e8` | `0x8400a39a` / callback allocation |
| other, including direct 2 | `0x0b` | 1 | `0x3e901f08` | `0x1c` / `0x70` | `0x8400a376` / checked startup allocation |

`s2:11–30,38–65` publishes the returned address **then** clears exactly these 32-bit words. The original routine itself does not check the result. The checked proposal does. These low IDs take the dynamic `0x84004ff8(type,1)` path in the unhooked getter (`s3:48–62,84–85`); `0x3e878000` maps to NULL there. `native_table_arg` describes that unhooked call, not the ABI of the checked wrappers. `s6:7–31` dispatches the checked wrappers with the return PC. `s5:4–26` shows the address/type validation before original continuation at the two normal sites. It does not show an equivalent type-11 validator or prove a safe native refusal unwind. The alternate request must be backed by actual accepted checked startup policy or refused, not routed through a normal-band lease. The names in `s5` do not turn direct stats input 2 into native stats band 1; the alias is in the FIFO caller.

Immutable loader definitions (compare fields/contracts in `s7:10–47`) can describe permitted types, sizes, alignments and placements if supplied, not give evidence of a live accepted transaction. The stats sizes above are **touched** bytes, not inferred allocator definition sizes. The checked stats provider must establish, in the actual current owner's admitted context, an accepted allocation/binding for this type and entry site, with current lifetime, sufficient extent, correct mapping and exclusive initialization access. Any live metadata operation must honor the same lock and platform semantics (`s7:43–47,55–75`). A cached address, success from an unrelated transaction, pointer plausibility, or the fixture's prefilled stats pointer slots cannot establish those facts. `s4:148–160` stops before the stats entry and installs scratch tables separately. `s5:28–73` keeps dispatch/readiness checks distinct; this proposal does not implement or change them.

`rx_fifo_init_static(..., &tail_band)` and `rx_stats_init_checked(tail_band, ...)` preserve the phase boundary. If the second call declines, the intentional static prefix remains and the proposal does not touch stats storage or its pointer slots. If the caller can preflight an already-live lease, `rx_fifo_init_checked` is stronger: on missing/denied lease it returns `RX_NO_STATS_LEASE` with no FIFO or stats stores or opaque helper call. Its preflight timing is a proposal, not native trace equivalence. A malformed lease span is refused before stores. The provider is responsible for acceptance and lifetime; this code cannot authenticate an owner or roll back a provider's actual transaction. No path writes ADM/READY.

## Tests (provided, not run)

From this directory, for host assertions on synthetic RAM:

```sh
cc -std=c11 -Wall -Wextra -Werror -pedantic -ffreestanding -c rx_provision.c
cc -std=c11 -Wall -Wextra -Werror -pedantic test_rx_provision.c rx_provision.o -o test_rx_provision
./test_rx_provision
```

Tests assert shuffled numeric key selection for both banks, band-2 alias including its stats tail, the complete 2,951-event write trace including halfword/byte order, the unselected bank and guard bytes, every staged pad, and both index cycles and rejected out-of-range indices. They also check bounded row scans and raw-address treatment, each stats request (including alternate selector 11), and a no-store refusal with a missing or declining provider. They never grant a dynamic lease or attempt to demonstrate actual checked allocation, hardware ordering, or hardware execution.
