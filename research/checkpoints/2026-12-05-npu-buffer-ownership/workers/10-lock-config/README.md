# W1700K 10-lock-config — semaphore selector configuration at `0x840065be`

**Source identity: 2026-12-05 checkpoint catalogue.** `routine.c` and `routine.h` cover the RV32 entry `FUN_ram_840065be`; `test.c` is for hosted verification. This is the configuration entry, not the ordinary acquire/release path and not an engine stop.

| ID | Source and role |
| --- | --- |
| s1 | `research/checkpoints/2026-12-05-npu-buffer-ownership/INTERFACES.md` — dated project and hosted I/O contract. Its image identities are context; no image is required by this proposal. |
| s2 | `@native/840065be` — assembly lines 32–65 are the implementation evidence. |
| s3 | `@native/840064b4` — assembly lines 26–62, acquire path for comparison only. |
| s4 | `@native/8400651c` — assembly lines 16–41, release path for comparison only. |
| s5 | `@native/84004212` — lines 12–13, `csrr a0,0x0f14` (`mhartid`) and return. |
| s6 | `research/checkpoints/2026-12-05-npu-startup-workers/w19.h` — supplied MMIO and hosted hooks; widths are in bytes. |
| s7 | `research/checkpoints/2026-12-05-npu-ingress-workers/workers/03-soc-locks/soc_semaphore.c` — prior acquire/release reconstruction, not a definition of this entry. |

## Observed CPU behavior

1. `0x840065c6` obtains the full 32-bit hart ID `h`. Then `0x840065ca` loads one 32-bit selector `s` from offset zero of the pointed-to object. The supported input layout is a naturally aligned, readable selector word at offset zero. No other field or selector-object write is observed. The caller must supply a valid object; an invalid pointer is not an out-of-range selector.
2. `bltu` at `0x840065ce` takes `s > 0x1f` **unsigned** to the `-1` return, with no MMIO. The hart call and selector load still precede that branch. A valid selector uses `s << 2` as the slot byte offset; it is not reduced modulo 32.
3. On the supported path the `sw` at `0x840065ec` writes the whole word `((h & 0xff) << 8) | 0x40`. This is the RV32 shift-and-`0xffff` mask in s2, not a read-modify-write. `lw` at `0x840065f0` reads one status word after the store. Both accesses have width 4. No extra read, retry, fence, or release is shown.
4. `slli` by 15 and the signed branch at `0x840065f6` test status **bit 16**, not bit 31. If clear, return `-8` (`0xfffffff8`). If set, the shift/mask extracts status bits `[15:8]` and `bne` at `0x84006600` compares that byte to **all** of `h`. Equality returns `0`; mismatch returns `-8`. In particular, `h > 0xff` cannot match even if the low byte agrees. The unsupported-selector return is `-1` (`0xffffffff`), distinct from these supported-path failures.

## Register bank and slot choices

Address terms below are written as sums; the assembly ORs disjoint bit fields. `d` is the slot byte offset, from `0x00` to `0x7c` by fours wherever a slot is used. For the comparison paths only, `B = (h & 3) << 10` selects `0x000`, `0x400`, `0x800`, or `0xc00` for hart low bits 0, 1, 2, or 3.

| Entry | Selector/slot rule | 32-bit write (address and value) | 32-bit read address | Return |
| --- | --- | --- | --- | --- |
| `65be` configuration | `0 <= s <= 31` unsigned: `d = s << 2` | `0x1ec03100 + d`; hart low byte in `[15:8]`, bit 6 set | `0x1ec03000 + d` | `0` if bit 16 set and byte equals full `h`; otherwise `-8` |
| `65be` out of range | `s > 31`: no slot | none | none | `-1` |
| `64b4` acquire (s3) | `d = (s & 0x1f) << 2` | `0x1ec03180 + d`; hart low byte in `[15:8]`, bit 6 set | `0x1ec03000 + B + d` | `0` on the same status predicate; otherwise `-1` |
| `651c` release (s4) | `d = (s & 0x1f) << 2` | `0x1ec03200 + B + d`; hart low byte in `[15:8]`, no bit 6 | none | `0` |

`65be` uses fixed write and read bases for **every** hart. The other entries are not called by this configuration routine.

## Hosted reference traces (expected, not captured)

Each row begins with `w19_call(0x84004212, 0, 0, 0, 0, 0)` returning the indicated `h`, then the selector load from a real host object, not from a guest address. `W4` and `R4` denote `w19_write` and `w19_read` with width 4. The read response is scripted independently of the write. These are reference expectations derived from s2/s5, not statements about test stdout or a device.

| Selector `s` | Hart `h` | MMIO after the helper and input load, in order | Expected return |
| --- | --- | --- | --- |
| `0x00` | `0x0` | `W4(0x1ec03100, 0x00000040); R4(0x1ec03000) -> 0x00010000` | `0` |
| `0x1f` | `0x3` | `W4(0x1ec0317c, 0x00000340); R4(0x1ec0307c) -> 0x800103a5` | `0` (last slot, fixed bank, other bits ignored) |
| `0x1e` | `0xff` | `W4(0x1ec03178, 0x0000ff40); R4(0x1ec03078) -> 0x0001ff00` | `0` (last possible matching hart byte) |
| `0x07` | `0x2` | `W4(0x1ec0311c, 0x00000240); R4(0x1ec0301c) -> 0x8000024f` | `-8` (bit 16 clear, despite a matching byte and bit 31 set) |
| `0x07` | `0x2` | `W4(0x1ec0311c, 0x00000240); R4(0x1ec0301c) -> 0x00010300` | `-8` (wrong byte) |
| `0x01` | `0x103` | `W4(0x1ec03104, 0x00000340); R4(0x1ec03004) -> 0x00010300` | `-8` (low byte matches, full hart does not) |
| `0x20` | `0x3` | none | `-1` (first rejected selector) |
| `0xffffffff` | `0x1` | none | `-1` (unsigned rejection; no low-five-bit alias) |

## Local verification

From the proposal directory, set `W19_INC` to the directory containing s6 and run:

```sh
cc -std=c11 -DW19_HOSTED -Wall -Wextra -Werror -I"$W19_INC" routine.c test.c -o test-lock-config
./test-lock-config
```

For an object-only check, set `RV32_CC` to a C compiler supporting RV32 and Zicsr:

```sh
"$RV32_CC" -std=c11 -ffreestanding -Os -march=rv32imac_zicsr -mabi=ilp32 \
    -I"$W19_INC" -c routine.c -o routine.rv32.o
```

The assembly was inspected; neither build nor the hosted tests were run here. The traces cover CPU-visible accesses and return decisions with synthetic words, not interconnect arbitration, a physical grant, or engine retirement. No board, firmware image, or production change is part of this verification.
