# r7 host-adapter producer observer

## Fixed register contract, not a register dump

The NPU regmap resource starts at `0x1e900000` (s4:77–93). All these are 32-bit **RV reads** in the order of one selected `sample()` (s3:30–38). The offsets are relative to the NPU resource, not to the MT7996 BAR. The r7 host values, direction and writing functions must be collected, not substituted with the values the gate expects.

| Word | SoC bus address | NPU offset | RV cache if published |
|---|---:|---:|---:|
| TX0 base | `0x1ec0d0a0` | `0x30d0a0` | `0x3e904718` |
| TX1 base | `0x1ec0d0b0` | `0x30d0b0` | `0x3e904714` |
| RX0 base | `0x1ec0d180` | `0x30d180` | `0x3e904710` |
| RX1 base | `0x1ec0d190` | `0x30d190` | `0x3e90470c` |
| TX0 count | `0x1ec0d0a4` | `0x30d0a4` | `0x3e904728` |
| TX1 count | `0x1ec0d0b4` | `0x30d0b4` | `0x3e904724` |

Bank spacing within each TX or RX pair is `0x10` bytes. The gate uses TX0 `1024 × 208` (`0x34000` bytes), TX1 `512 × 208` (`0x1a000` bytes), and RX0/RX1 `512 × 24` (`0x3000` bytes each). It reads **no RX counts**. These are the gate's extents; neither a count-minus-one index mask nor an RX count-register layout is inferred. The request region must be 256 bytes; the pool is `request.base & 0xff000000` with a 16 MiB extent. Bases must be page aligned, in this extent, mutually disjoint and disjoint from the request's 4 KiB mailbox page. The cache transforms base words with `(word & 0x3fffffff) | 0x40000000`; counts are copied verbatim. The selected gate fences and publishes byte `0x3e90472c` only after all six cache words (s3:56–94). Neither cache RAM nor the flag is an NPU ring register.

## Whose chronology

- The native wrapper looks up TX descriptor bases with selectors 3 and 4 and stores their results at `0x3e9021ec` and `0x3e90459c`. The setup helpers precede the call at `0x8400e37a`; only after the call returns does the wrapper write the start word `0x3e904708` (s2:45–75). The stock call is to `0x8400f832`, which polls TX1 and RX1 base for nonzero and writes the installed byte *before* the final RX1 cache store (s10:35–77). The selected call at the same wrapper PC instead targets `0x84047000` (s1:5). Its REFRESH double-samples and checks stability, bound bootstrap and admission state, and its RUN path rechecks the sample before returning (s3:104–150). A six-word join does not establish any of those state transitions.
- The previous full r7 replay completed the 301-exchange constructor and 38 hardware-start exchanges on the same stopped owner, with the ordinary radio MCU path still stopped (s9:25–51). The linked band-1 path calls the provider with 512 TX1 entries, 208-byte descriptors, 40-byte software entries and event argument zero. The modeled coherent allocation is based on that geometry; band 2 reuses TX1, distinct from TX0 (s8:100–120,139–143,207–225). The tap records actual provider arguments, allocator calls and returned CPU/DMA addresses; a containing or same-base modeled allocation is a candidate, not a proof of a physical shared owner. The later `desc_writes` in s8:95–98,155–170,238–245 and the RRO BAR fields in s7:193–245 are not these registers. No data packet is needed for this tap.
- IRQ mask configuration is separate: RX0 bit 16 at `0x1ec0d034` (`0x30d034`), RX1 bit 17 at `0x1ec0d038` (`0x30d038`); status/W1C is at `0x1ec0d030` (`0x30d030`). IRQ enable calls and these regmap operations are configuration/handler evidence. Selected DT positions 9/10 are SPI 118/119, GIC INTID 150/151 (level-high). Linux virtual IRQs 70/71 in the replay and 701/449 in the independent provider probe are not SPI numbers. The retail driver is a separate comparator, not the r7 writer (s4:96–155, s8:144–152, s9:77–105). s5:85–118 explicitly writes modeled status and schedules a guest ISR from the test. Neither that schedule, the configured mask, nor the six reads identify an electrical/device-origin IRQ.

## Running on the existing private offline owner

Keep the three Python proposal files together. Use the checkpoint's normal local Python path and dependencies (s9:131–145; add the proposal directory to `PYTHONPATH` when importing it in a private child). Use the **existing pinned selected r7** offline loader, constructor and hardware-start child, not s4's 23-message provider-only `Tape`, a bare firmware image, or s6's packet-only hook (which is too late). Do not select a packet diagnostic schedule that asserts IRQ, resumes the RV to collect a sample, or drives release or drain. Keep all writes by the existing initialized driver and harness as originally scheduled. Do not patch the repository or any guest binary.

Place the tap at the pre-constructor seam in that private child. This is the callable integration; `h`, `w`, `wire`, `out`, `trial` and `Start` are the original objects from that child, not replacements:

```python
from hostadpt_observer import Observer

# abi = stages.l; original_constructor is the existing sequence that leads to
# Start (including the original w.prepare()/h.execute() where applicable).
tap = Observer(h, w, wire, abi, gate_elf=local_selected_gate_elf,
               request=existing_request_region, input_receipt=existing_run_identity)
with tap:
    original_constructor()
    tap.run_start(Start(h, w, wire, out, trial))
# Serialize tap.result() to a fresh private file if not using the CLI.
```

For the CLI, expose `configure()` in a trusted private adapter and return `(observer_kwargs, original_constructor, original_start_factory)`. It supplies the same objects using keyword names `h`, `w`, `wire`, `abi`; the start factory is zero-argument and constructs the original `Start` with that same owner. `configure()` only builds/loads the existing offline objects; do not run the guest constructor there. The CLI runs each supplied callable once. The proposal does not assume an unpublished launcher flag or cross-process injection point.

```sh
python hostadpt_observer.py /private/path/to/existing_child_adapter.py \
    --output /private/path/to/new-hostadpt.json --require-agreement
python -m unittest -v test_hostadpt_observer
```

Optional inputs: `gate_elf` is a path to the existing linked selected gate ELF, not a requested firmware dump; `request` is a JSON-ready `{"base": observed_bus_address, "bytes": observed_size, "provenance": "..."}` from the boot request plan, not a message to send; `input_receipt` is the original child's JSON-ready pin/selection record. Pass `arm_aperture` only if the replay already has a known ARM guest VA mapping for this same NPU resource. Do not map anything to make the observer work. With no direct guest view the tap still tracks the true regmap token; it cannot observe unmediated accesses in an unknown alias.

## Reading the result and limits

- `events` are in order with `phase`, number of exchanges completed at the event (`wire`), access address/offset, width/direction, and the guest PC and linked caller label where available. `regmap-call` records the native arguments, including a real RMW mask; a mask of `0xffffffff` on plain read/write denotes the access width, not the hardware's writable-bit definition. Follow the `service` sequence to the result and related backing accesses. An RMW's **requested bits** are not its resulting word. A `backing` store without a joined call is model evidence only. The tap never calls `get32` or `put32` to obtain a register snapshot: it only forwards calls the original model already received. A successful regmap write without a backing observation is an accepted API value, not readback.
- `joins` lists the six last eligible host writers, pre-write allocation candidates, optional boot pool and gate geometry, and complete ordered RV sample groups. The independent sample hook needs both the e37a JAL target and the linked `sample` bytes to match existing executable RAM. Only naturally retired reads reported by Unicorn in that function's PC extent qualify; `f832`, cache snapshots, missing MMIO, and hooks bypassed by the fast model cannot substitute. A later unjoined model write prevents attributing the sampled data to the earlier host even if the values agree. Empty samples, missing values or absent pool/request evidence mean unavailable, not zero. `--require-agreement` requires the 301/339 frontier, six comparable host values, and at least one complete crossed sample. It does not certify the entire raw/live pair or check admission, READY, MMIO ordering on silicon, IRQ delivery, or a physical drain.
- Recording detaches on return from the existing hardware call, before duplicate startup, refill or the separately scheduled packet tests (s8:226–248). It doesn't change the order or outcomes of the supplied replay. It never invokes a handler or issues a new classifier, release, register or device operation. `test_hostadpt_observer.py` uses synthetic well-formed words and a Python callback double only. The observer, assertions and actual linked replay were **not executed** for this proposal. The excerpts don't specify the actual r7 writer names/values for every word, boot request address, or whether all accesses go through the observable callbacks. Those need a local offline observation receipt; the static table isn't that receipt.
