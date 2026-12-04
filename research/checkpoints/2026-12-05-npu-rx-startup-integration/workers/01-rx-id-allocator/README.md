# W19 ordinary RX ID-pop (0x84004c16)

`w19_rx_id_pop_4c16()` is a zero-argument entry returning the raw RV32 `a0`
bits, as consumed by s4:49–51. It needs the existing W19 header (s3).
The native caller supplies the firmware `gp` and the privilege to read
`mhartid`; the local architecture header assumes neither a fixed gp nor a
host-mapped guest address.

Use s2 assembly for access order. CSR 0xf14 is sampled before the selector.
The selected lock request is followed by the word read-back (s2:57), even
though its value is discarded. The boundary is read before the stats
pointer (s2:71–72). There is no separate IRQ save/restore, CSR write, spin,
or `fence` here. This preserves the native sequence without asserting what
physical exclusion or memory ordering the controller provides.

Empty means the 16-bit successor (zeroed if equal to the word limit) equals
the producer boundary, **not** that the old consumer equals it. Only a pop
loads the slot at the old consumer and publishes the successor. Both paths
send the native release command. The success ID is a signed halfword; a
slot containing `0xffff` produces the same bits as empty, with different
state changes. This consumes only from the published ordinary ring. It
neither inspects nor recycles pending TX owners and is not a validation
layer for malformed metadata or mispublished IDs.

## Offline build recipes (not run)

From the proposal directory, set `REPO` to the local checkout root:

```sh
W19="$REPO/research/checkpoints/2026-12-05-npu-startup-workers"
cc -std=c11 -O2 -DW19_HOSTED -Wall -Wextra -Werror -pedantic \
   -I "$W19" routine.c test.c -o rx-id-pop-test
./rx-id-pop-test

riscv32-unknown-elf-gcc -std=c11 -O2 -ffreestanding -Wall -Wextra -Werror \
   -march=rv32imac_zicsr -mabi=ilp32 -I "$W19" -c routine.c -o rx-id-pop.o
```

The test matches every CSR/bus event and full modeled words after each
case. Read-back values, table geometry (including the full u16 index range),
CSR values, and the unrelated pending-owner cookie are synthetic. This is
an ordinary functional check; like the storage-only model in s5:64–65, it
does not establish hardware lock, IRQ, or drain behavior. No production
link, patches, target binaries, or hardware are involved.
