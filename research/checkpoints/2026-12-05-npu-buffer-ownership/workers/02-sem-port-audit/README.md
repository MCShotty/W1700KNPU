# Native RV32 semaphore-port comparison

Run with Python 3 and the RISC-V-enabled Python Unicorn bindings:

```sh
python3 -m unittest -v test_sem_port_native
W22_TX7=/local/path/to/raw-tx7-code python3 -m unittest -v test_sem_port_native
```

The raw test class skips only if `W22_TX7` is unset. A supplied unreadable or
wrong input fails. `RawTX7` verifies the full SHA-256 from **s1/s8** before
mapping the raw CODE at `0x84000000`, using the addressing layout in **s6**.
No original image bytes are included. Each `pop`, `try_acquire`, or `release`
call uses a fresh VM, a seeded caller and ordinary guest memory. It records
instruction PC, address, width, value and order for actual guest data accesses.

Let `s = (selector & 31) << 2`, `b = (hart & 3) << 10`, and
`o = (hart & 255) << 8`. The **s2–s5** listings give these port operations
(all 4-byte, in time order):

| Call | Request | Read | Release | RV32 `a0` at caller |
|---|---|---|---|---|
| Inline `84004c16` | `W(1ec03180\|s, o\|0x40)` | `R(1ec03000\|s)` | `W(1ec03200\|s, o)` | signed halfword ticket or `-1` |
| Try `840064b4` | same | `R(1ec03000\|b\|s)` | none | 0 iff bit 16 is set and owner byte equals hart, else `-1` |
| Release `8400651c` (separate call) | none | **zero reads** | `W(1ec03200\|b\|s, o)` | 0 |

At `84004c44` the load is `c.lw a4,0(a4)`; at `840064f4` it is
`c.lw a5,0(a4)`. `_call` checks `rs1 + uimm` before executing either load.
An explicit reply word (including zero) yields one guest read and is checked
in `rd` at the next instruction. `None` means withheld: the code hook stops
at the load with unchanged registers and zero guest reads; no ring/stat access,
release, or caller return follows. This is a stop-point model, not an
interconnect arbiter. Neither a matching status nor a completed discarded read
proves a physical grant or mutual exclusion. A release test is never a
continuation of a failed or waiting try.

**Evidence vs. tests:** The listings and the host's earlier failure report
are observed. The staged revision has not been executed here. Its focused
controls cover split immediates, unequal registers, address mismatches, and
zero versus withheld replies. The raw tests retain explicit call/read/write
counts, check harts 0 and 7 and slots 3 and 31, and keep ring statistics enabled
while checking live/empty, wraparound, actual instruction order, and caller
return. The host can rerun them with its local pinned CODE.
