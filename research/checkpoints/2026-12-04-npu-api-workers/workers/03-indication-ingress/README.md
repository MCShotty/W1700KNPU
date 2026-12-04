# RV32 indication front end (`0x8400c284`)

Private standalone proposal. `rv32_indication.c` uses only freestanding C11 and `stdint.h`. It neither dereferences guest addresses nor initializes any production state. The named layout is a transcription of the native global slots, for use with a supplied address space; it is not a live binding. The caller must serialize the consumer of the indication ring and supply a valid mapped state and callbacks. All per-call scratch is local except the separate descriptor consumer's context.

## Observed contract

| Part | Reconstruction | Evidence |
|---|---|---|
| Select | Increment attempt counter at stats `+0x144`. One two-word entry at `base + 8*index`. Compare first read of word 1 shifted by 29 against the expected phase byte. Mismatch returns `1`; no header decode, cursor move, credits or ack. | s1:48–65,353–405 |
| Accept/header | Increment stats `+0x148`. At slot `0x5ff` write the new phase `(observed_phase+1)&7` before loading the header. Read word 0 then reread word 1; no second phase gate. Selector is word 0 bits 0–11, initial ticket bits 16–27, ticket count is word 1 bits 0–12. Preserve raw header words for the consumer. Matching zero count still accepts and advances the primary. No primary row clear. | s1:56–78,393–405,537–558,935–939 |
| Ticket / row | For ordinal `n`, `t = (first+n)&0xfff`, `low = t&0x3ff`, `gen = t>>10`. Exactly selector `0x400` uses the special base and row `low`. Others load a root at `station_roots + 4*(selector>>3)` and use row `((selector&7)<<10) | low`. Both kinds have eight-byte entries. | s1:416–448,574–584 |
| Validate | Compare the **entire** upper byte of address word 1 with `gen`. `0xff` gets one 100-iteration delay and one reread; the station root is reloaded, the special base reused. On persistent or immediate mismatch bump stats `+0x14c`, no descriptor work/credit. A match loads address word 0 even for zero records; the count is `(word1>>4)&0x7ff`. Both branches store only byte `+7` as `0xff`. | s1:449–474,574–584,695–702,979–980 |
| Credit | For a processed block, write a 16-bit `((raw_link - origin) mod 2^32) >> 7` truncated to 16 bits, at `credit_base + 2*credit_index`; advance the 16-bit cursor wrapping at `0x2000`. Bump optional credit stats `+0x40`. A complete group of five is credited before the `+0x78` link load, even when no more records remain. A short final block is credited after the generation store and any in-loop fourth-ticket ack. These are source-block credits, not descriptor ID releases or a host/DMA completion report. | s1:489–517,581–609,654–702 |
| Ticket ack | Make a 32-bit write through the pointer at `0x3e904610` after every fourth ticket, and once at end for a nonzero remainder. Value is `(t<<16)|selector` for the last ticket of that group. Mismatching and zero-record tickets count. An in-loop write precedes that ticket's short-block credit; a final remainder write follows it. Zero tickets produce no ticket ack. | s1:475–488,518–536 |
| Primary ack | After the ticket loop store the next primary index. Increment the ack byte modulo 256 and store it. If bit 7 is now set, write the **consumed slot** through the pointer at `0x3e902a9c` plus `8`, then reset the byte. From byte zero this is every 128 accepted primaries, including zero-count ones. Return `0` for a consumed primary, not a packet count or payload success. | s1:537–573; s2:193–212 |

`s4:6–9,33–36` and `s5:72–120,123–137` govern a separate cold seed with word 0 zero and word 1 `0xe0000000`. This word describes phase 7 with zero tickets to this reader. It misses a phase-0 cursor, but would accept at phase 7. The cold reservation and readback contract does not supply a live starting phase, ack seed, exclusion for this reader, or readiness. No changes to that contract are proposed.

## Descriptor boundary and unresolved behavior

- The scoped callbacks and chunk boundary are proposed source factoring, not native calls. On a matching nonempty address entry, `consume_block` receives the original header and entry, and a contiguous chunk of 1–5 records. It receives the raw link and the `0x40000000` control and `0x80000000` record aliases with the low 30 address bits retained. For record `k` within that chunk the native address calculation is `0x80000000 | ((control_address + 24*k) & 0x3fffffff)`. Scratch can carry across chunks and tickets within the same primary, including over stale tickets. Scope hooks are notifications only; no end-of-primary descriptor flush is imputed.
- The consumer must separately handle descriptor fields, cache-discard sites, aggregation/abort and direct enqueue/FIFO/drop behavior (s1:597–653,703–830,863–934,943–978). The front end neither interprets these flags nor simulates their downstream effects. In particular `s1:831–862,940–942` shows a load at `+0x7c` *before* the stack-delay loop and repeated tests of the loaded register; the pseudocode at `s1:96–110` looks like repeated loads. The field's meaning and the required cache/timing behavior are not proved. Nothing here sets that field, polls it or declares it ready.
- Delay timing, live table/root provisioning and allowed pointer changes, visibility rules, invalid input/address faults and concurrency are outside this proposal. The mock does not change any pointer during the delay; it can publish the generation byte once in a scripted retry test. No fullness gate, IRQ-after-write, extra fence, readiness, ownership transition beyond the observed stores, or completion/drain inference is added. `s2:207–224` separates the indication writes from host publication, and `s3:20–23,38–46` explicitly does not establish physical/forced-ready results.

## Differential tests (provided, not executed)

The Python suite checks the C implementation against a separate assembly-derived projection (a per-record oracle, not an execution of the binary). It compares the return, ordered non-stack loads and stores including widths, ordered MMIO writes, retry and consumer observations, and final RAM. Literal assertions anchor the `s2:162–212` fixture subset (head 31 or 1535, ticket `0x415`, partial credit `3`, ack byte seeded to 127); they do not validate the s2 staging, copying or host code. Additional synthetic vectors cover a cold-fill phase miss versus accepted zero count, FF recovery and FF still stale, exact four-ticket batching, station lookup across `0xfff -> 0`, exact-five link load, six-record chain, short credit on either side of the two ticket-ack positions, both cursor wraps, and a naturally counted 128-primary gate.

Suggested commands from this directory (host compiler with the usual C enum ABI, Python 3; no project imports):

```sh
cc -std=c11 -Wall -Wextra -Werror -ffreestanding -fno-builtin -c rv32_indication.c -o rv32_indication.o
cc -std=c11 -Wall -Wextra -Werror -ffreestanding -fPIC -shared rv32_indication.c -o librvind.so
python3 test_rv32_indication.py ./librvind.so
```

The first command can use an RV32 cross compiler to check the core on an RV32 target; the shared library for the differential suite must be a host build. None of these commands or tests has been run as part of this proposal.
