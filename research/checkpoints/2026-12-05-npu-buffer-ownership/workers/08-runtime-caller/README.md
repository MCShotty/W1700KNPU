# Ordinary RX consumer: `0x84009da4`

`runtime_9da4.py` is a standalone Python 3 decoder and single-invocation Unicorn RV32 harness. `test_runtime_9da4.py` uses `unittest`. Work locally with existing raw CODE paths (`W22_TX7`, `W22_PARENT`, and/or `W22_RETAIL`); the role's full SHA-256 is checked before decoding or mapping execution. Whole firmware/ELF files are not accepted. Unicorn with RV32 support is needed only for the dynamic cases. No image bytes are included or emitted.

```sh
python3 -m unittest -v test_runtime_9da4
python3 runtime_9da4.py W22_PARENT                    # decode/check only
python3 runtime_9da4.py W22_TX7 --ring 1 --case empty  # trace; omit --image to use the env path
```

Native tests explicitly skip if no image path is configured. With a path configured, pin/layout or execution failures are test failures. **Status:** this proposal and its tests were not run here. The source facts below come from the catalogue, not new execution; s5 reports archived initialized *startup* observations, not `9da4` observations.

## Static facts checked on the pinned image

| Caller | Call PC / form | Target | Link PC |
| --- | --- | --- | --- |
| Ordinary RX `0x84009da4` (s2) | `0x84009e74` / `jal ra` | `0x84004c16` | **`0x84009e78`** |
| Original RX startup `0x84009fc8` (s3) | `0x8400a0e0` / `jal ra` | `0x84004c16` | `0x8400a0e4` |
| W20 source-built startup (s1, parent CODE only) | `0x84055c32` / `c.jalr s9` | `0x84004c16` with s1's incoming `s2=0x84005000` and `addi s9,s2,-1002` at `0x84055bf2` | `0x84055c34` |

The W20 local target proposal at `0x84056000` is not applied. Neither startup caller is executed. At `9da4`, the full `a0` indexes the cursor at `gp+0x3d4+4*a0` and the ring base at `0x3e901f28+4*a0`; descriptor stride is `0x20`. For the two populated rings (s3), stats pointers are `0x3e901f04` (ring 0) and `0x3e901f18` (ring 1). The stats branch and the doorbell offset use the low byte of the ring number; the latter is `0x1fb50908+0x10*(a0&0xff)`. The other stats-pointer arm, `0x3e901f08`, is decoded but not used to invent a third RX ring; the pop itself uses that pointer (s4).

At `0x84009e32`, signed `bge s9,zero` classifies word `desc+4`: sign clear goes to `0x84009fa4` (no descriptor); sign set goes to `0x84009e36` (owned as seen by this caller). At **`0x84009e78`** the pop has returned, but the `c.li a2,-1` has not executed at the boundary stop. Only the `beq` at `0x84009e7a` classifies exactly `0xffffffff` as refusal (`0x84009f18`); otherwise control reaches `0x84009e7e`. Inside the pop, the separate equality at `0x84004c78` compares the wrapped next head with the stored boundary (s4).

## Bounded paths and helper limits

- **No descriptor:** sign-clear posted word, diagnostic flag clear. Tests expect no pop/port I/O, an unchanged cursor write, and caller return `0`. The peer ring has an independently initialized descriptor state to catch wrong-ring selection.
- **Pop return:** executes both native return paths (`0x84004cb2` for a ticket, `0x84004cca` for `-1`), stops on the real link and checks `a0`, `ra`, the selected ring data, free-ID cursor, and the port request/read/release order. Entry at `9da4` uses an initialized ABI frame and a one-descriptor budget, with no reset sequence. Only `mhartid` is supplied in the code hook as a read-only input (s6). The port read completes against isolated register storage; its value says nothing about a device grant.
- **Owned, ticket available:** proceeds past the comparison, stores the replacement buffer word at `desc+8` then `0x800` at `desc+4`, and stops at real `0x8400f1ea` entry (`0x84009eb6` / link `0x84009eba`). Tests check old buffer word, low-16 length, sign-extended old ID, `desc+0x10`, and frame scratch pointer. No cursor/doorbell publish or final caller return is claimed on this path.
- **Owned, pop refuses:** follows the native `-1` path through failure accounting and repost (`desc+4=0x800`, old buffer word unchanged), selected doorbell and cursor advance, including wrap from `0x3ff`. The single failed item skips the tail helper and the caller returns `1`. This status is not a replacement, delivery, or physical completion.
- **Other boundaries (s2):** nonzero no-descriptor diagnostic *only when the flag equals 1* calls `0x8400bad6(0x96)` at `0x84009fb8` / link `0x84009fbc`; the diagnostic test stops at entry. If `0x8400f1ea` returned `-1`, the old-ID put would be `0x84009f6c` → `0x84004b96` / link `0x84009f70`. Batch-of-eight and eligible tail notifications would be `0x84009f58` and `0x84009f9e` → `0x8400f1b4` / links `0x84009f5c` and `0x84009fa2`, respectively, after writing the ring index. These post-transfer boundaries are static only; no helper result is supplied.

Fixtures seed legal ring words and distinct aligned live versus available buffer IDs; no payload is read. The trace is CPU activity in a bounded sandbox, not an IRQ/completion model, multi-hart arbitration test, proof of physical exclusion, or engine retirement claim. No device contact or production changes.
