# Offline reconstruction: `0x8400990e` and `0x84009960`

## Assembly findings

- **`990e` (s2:23–43):** `lui ...,0x1fb51` and the `-0x7f4` displacement give `0x1fb5080c`. `s0` comes from `0x84009916 + 0xba8fb000 - 0x256` modulo 2^32, i.e. `0x3e9046c0`. The initial loads put the device word in `a4` and the comparison word in `a5`; after each delay their destinations swap. In both cases the device `lw` precedes the comparison `lw`, and equality uses all 32 bits. On initial equality there is no wait. Otherwise call `0x84003712(10)` and reread both, repeating on mismatch. The normal `ret` occurs only on equality; it leaves incoming `a0` untouched if there was no delay, or propagates the last delay's raw `a0` otherwise.
- **`9960` (s3:33–62):** `s0 = 0x1fb51000`; each `lw -0x1c(s0)` reads a full word at `0x1fb50fe4`. `a5 << 16 >> 16` (logical RV32 shifts) tests just the low 16 bits. `s1` starts at zero. Call `0x84003712(100)` before the first outer read (`9976`). If nonzero, the inner loop (`9996`) waits 100 before each reread (`999e`). After an inner zero, wait 100 again (`99a8`), set `s1=1`, and take a fresh outer read. An outer zero always waits 100 (`9980`); if unarmed, set `s1=1` and reread, otherwise restore the frame and tail-jump from `9992` to `0x84004e1c`. No read follows the final wait. Busy can reappear on an outer recheck; the code is not a test of continuous zero occupancy. The all-clear trace has two reads and three waits. The tail receives the last delay's raw `a0`, not an explicit argument or result code initialized by `9960`; if it returns, it returns to the original caller.
- **Delay and return (s5:43,49–120):** the `delay1ms` counts are nominal 10 and 100 ms, not deadlines. `3712` computes a 32-bit tick target `count * factor * 1000` (factor 25 if the word at `0x3e904690` is nonzero, otherwise from `0x840040e4`). It tests the timer enable bit in `0x1ec10100` selected by the low 5 bits of the word at `0x3e9000a4`. The enabled path snapshots the reload through the pointer at `0x3e9000c4`, samples the down-counter through the pointer at `0x3e9000b4`, and accumulates decrements with wrap handling until it meets the unsigned tick target. This path leaves raw `a0=1000`; the disabled path tail-logs and does not enforce the delay. Neither poller has a retry limit or timeout result, nor branches on any delay result. They can wait indefinitely. Their own poll instructions do not write device/control state or issue a fence.
- **Original SET dispatch (s4:63–88,99–119,237–256):** in `0x8400e084`, selector **6** is the `run buf id reset` case. The corresponding assembly block logs, calls `990e` at `0x8400e0ae`, then calls `9960` at `0x8400e0b2`, and if control returns, tail-jumps to `0x8400a3bc` at `0x8400e0bc`. No result check gates either next step. **SET(4)** (`npu stops rx`) logs and clears/sets stop flags; it does not call these routines. SET(7) does not call them either. The selector label is from the listing's decompiled switch; the calls and jumps are visible in assembly, but the jump-table words are not shown.

## Read-only scope

Equality and masked zero here are local register observations, not epoch-tagged evidence of external ingress retirement. The poll instructions do not inspect or publish barrier state; opaque callees are not drain evidence. In s7's isolated epoch-1 `first-status` and `terminal` traces, all eight worker marks matched the epoch and `workers_parked` returned 1, but `drained.INGRESS` was 0 and `reclaimable` returned 0. A missing drain mark does not measure physical occupancy. The separate s6 SET(4)/GET(3) modeled worker trace also is not evidence of physical DMA containment. Neither poll result justifies marking an ingress drain or releasing resources.

## Build and test (recipes only; not run)

```sh
cc -std=c11 -DW19_HOSTED -Wall -Wextra -Werror routine.c test.c -o wlan_poll_test
./wlan_poll_test

# Freestanding compile-only check; do not link into firmware or run on hardware.
clang --target=riscv32-unknown-elf -march=rv32imac -mabi=ilp32 \
  -std=c11 -ffreestanding -Wall -Wextra -Werror -c routine.c -o routine.rv32.o
```

`w19.h` is the s8 interface. The C functions preserve ordered access and call traces; the exposed `a0` values are register observations, not firmware status returns. The terminal hook uses zero explicit arguments and carries residual `a0`; other incidental argument-register values and a native tail link/PC are not represented by the C ABI. The timer helper and terminal target are not implemented. Hosted tests run only on scripted data and check access widths, order, delay arguments, no writes/fences, and the exact terminal event (or its absence). A cut matches the next event but exits the observer before supplying it, so the finite pending tests never substitute a zero or a return for a busy loop. The prefixes are not hardware liveness tests.
