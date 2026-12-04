# RX buffer ownership through the checked loader

The [W20 parent](../2026-12-05-npu-rx-startup-integration/REPORT.md) ran the original ID pop
2,048 times at startup. This experimental pair runs the [freestanding C reconstruction](../../../firmware/npu/rx-buffers/)
for those same calls. The separate runtime service still uses the original implementation.
Neither production TX7 nor its source lock changed.

## The pair and the two callers

| | Parent | Experimental child |
| --- | --- | --- |
| Startup pop entry | `0x84004c16` | `0x84057000`, 144 linked bytes |
| Startup call and true return | `0x84055c32` / `0x84055c34` | Unchanged |
| Runtime service call and true return | `0x84009e74` / `0x84009e78` | Unchanged; calls `0x84004c16` |
| Selected getter, logger, RX fences and admission gate | Present | Byte-identical |

The [build and actual C loader](PAIR.json) admitted only the four-byte startup target selection and
the 144-byte body. The first proposed page, `0x84056000`, was rejected: the selected packet-header
component occupies its beginning. The final page is zero in the parent and outside the declared
reservations. Raw DATA differs only in the embedded CODE digest. Two loads of the child passed;
five mixed/corrupt pairs failed before a copy or I/O, and ten separately re-digested forbidden
changes were refused. Candidate CODE: `e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54`.
The [independent verifier and Ghidra evidence](STATIC.json) bind the actual raw inputs, linked ELF,
in-place instruction, and closed reset. This verifier also rejects the occupied header page.
The [separate production rebuild](PRODUCTION.json) reproduced all 23 selected component ELFs,
CODE, DATA and manifest byte-for-byte, and passed 25 linked-image tests. The repository suite passed 607 tests.

## CPU observations

- [Two fresh loader-published resets](BOOT.json) matched the original 8,192 ordered descriptor effects,
  256 KiB L2 footprint, selected allocation routes, both ring publications and all-eight-parked gate.
  Both performed 2,048 pop calls and 6,144 semaphore-port accesses. The parent status load put
  `0x10000` into a register. The child executed `lw zero,0(a0)` exactly 2,048 times; its reads retired
  but returned no architecturally observable value. The observer never substitutes zero or rereads
  a port to manufacture one. This matches the [RISC-V load semantics](https://docs.riscv.org/reference/isa/v20260120/unpriv/rv32.html).
- [144 two-hart histories](SHARED_POP.json) execute the real instructions against shared SRAM.
  They include both requested grant orders, same-bank harts, stalled reads, counter and index wrap,
  a pause after cursor advancement but before release, and a second hart returning before the first.
  The independent [typed checker](CERTIFICATES.json) accepted all 144 certificates extracted from
  freshly rerun CPU traces, including 96 incomplete prefixes. Port exclusivity is an **explicit
  interconnect model**, not a measurement of the chip's arbitration. Live fixture IDs are unique;
  unused poison values do not stand in for valid entries.
- [Six full two-ring setup schedules](CALLER.json) used the actual nested pop on each image;
  only the ring-base getter and refusal logger were modeled. Empty, one remaining, a refused second
  ring, wrap and an occupied `0xffff` halfword were exercised. In the last fixture, six occupied
  IDs were consumed but the caller accepted five. Refused descriptors and both surrounding guards
  remained unchanged. This is not a claim that the physical board issues `0xffff` as a packet ID.
- [Sixteen paired runtime-service boundaries](RUNTIME.json) distinguish the original runtime caller
  from startup on the actual W20 and W22 images. Native pop returns, empty handling, and the next
  normal helper entry are separately identified. No interrupt or downstream completion was fabricated.
- The [ordinary fallback catalog](CATALOG.json) executed independently on production TX7 and W20;
  the original leaf is byte-identical in W22. Both ROMs define six upper-range and eighteen
  lower-range IDs, none zero-sized. Twenty-five positive histories per image exercised actual
  first entries, alignment and hits. An exact-fill prefix produced two native start-bound refusals
  per image. A 100-entry quota refusal is unreachable from these 24 distinct real definitions;
  fixture-only branches are not presented as native executions.

## What the selected STOP did

A [new whole-callback trace](STOP_BUS.json) matched the first ten replies and all earlier named
observations from the [selected owner](../2026-12-05-npu-rx-startup-integration/STOP_OWNER.json).
It covers every CPU data access in exchanges 8, 9 and 10, including those outside named functions.
STOP had 491 instruction observations and 151 data accesses, 18 outside the named functions.
Its external writes were mailbox acknowledge `1`, outgoing flags `7` and interrupt completion
`9` at `0x0c200004` from `0x840030dc`, consistent with mailbox source 8 plus one. None of the
monitored GDMA, PPE configuration, host-ring configuration or ring-publication registers were
accessed. The trace sees **this CPU callback**, not independent bus masters.

The [ordinary QDMA/copy ownership audit](OWNERS.json) checks seventeen published Linux ownership
transitions and the separate GDMA guard evidence. No engine ticket is bound to this STOP
generation. Pending TX remains retained. Hardware grant ordering, external ingress/IRQ/DMA/TXFREE
retirement, device-originated READY, full FIT boot and real client traffic remain open.

## Workers and replay

[Twelve direct OpenAI API workers](WORKERS.json), `gpt-6.2-sol` at `max`, submitted all assignments;
160 confirmed responses include the follow-ups. [Independent qualification](QUALIFIED.json) passed
103 Python tests without skips, plus three hosted C and freestanding RV32 builds. The [integration
deltas](INTEGRATIONS.json) correct the upper/lower labels against the actual ROMs; the worker
submission and local integration hashes are recorded separately.

Use the canonical Linux checkout with the same prepared offline inputs and private verified W20
ELF export as the parent checkpoint. From the repository, the replay entry points are:

```sh
repo=$(git rev-parse --show-toplevel)
export PYTHONPATH="$repo/tools:$repo/tests:$repo/tests/npu:$repo/.local/npu-reset/python-lib"
cd "$repo/research/checkpoints/2026-12-05-npu-buffer-ownership"
python3 -B buffer_pair.py --export "$XDG_RUNTIME_DIR/w1700k-rx-buffers-22"
python3 -B buffer_reset.py
python3 -B shared_pop.py
python3 -B certificates.py
python3 -B ring_caller.py
python3 -B stop_bus.py
python3 -B buffer_workers.py qa
python3 -B production.py
```

Export refuses to overwrite an existing directory. `cross_checks.py` accepts `runtime`, `catalog`
or `owners`; `static --bundle PATH` checks the private Ghidra bundle for the exported child ELF.
No binary firmware, device backups or credentials are included.
