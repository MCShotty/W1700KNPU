# W22 child: ordinary RX runtime parity

This companion leaves the baseline harness and tests intact. `W22_PARENT` is the corrected W20 CODE; `W22_CHILD` is the independent W22 candidate CODE from s7/s8 (not the production loader's TX7 row). The harness reads both local files, validates each full SHA-256 before decoding, and maps each image into a separate RV32 Unicorn instance at `0x84000000`. It compares the actual complete `9da4` routine and original `4c16` body through its last return, and checks the mapped bytes against each input. No firmware bytes are included in this proposal.

```sh
W22_PARENT=/local/w20/CODE W22_CHILD=/local/w22/CODE python3 -m unittest -v test_w22_child_runtime
W22_PARENT=/local/w20/CODE W22_CHILD=/local/w22/CODE python3 w22_child_runtime.py --ring 1 --case owned --phase pop-return
```

Use Python 3 with RV32-capable Unicorn. Without `W22_CHILD`, the local image pair class is explicitly skipped. With it set, both files are required; a wrong label, changed bytes or missing path is an error. `--image W22_CHILD` runs the independently pinned child alone.

## Three different callers

| Caller | Call instruction | Target | True link |
|---|---|---|---|
| Ordinary runtime `0x84009da4`, W20 **and** W22 (s2) | `0x84009e74` `jal ra` | `0x84004c16` | `0x84009e78` |
| Original native reset RX `0x84009fc8` (s3) | `0x8400a0e0` `jal ra` | `0x84004c16` | `0x8400a0e4` |
| W20 source reset RX (s1/s8) | `0x84055c32` `c.jalr s9` | `0x84004c16` | `0x84055c34` |
| W22 source reset RX (s7/s8) | same loaded `c.jalr s9` bytes | `0x84057000` | `0x84055c34` |

The pair decodes `0x84055bf2` as `addi s9,s2,-1002` in W20 (incoming `s2=0x84005000`) and `lui s9,0x84057` in W22. It also checks the candidate's 144-byte target digest. This is a **static** startup check, not a reset simulation. All new dynamic trials start at `9da4` and do not execute either startup path or the new body.

## Native checkpoints and scope

- Rings 0 and 1 use different 1024-slot descriptor arrays (stride `0x20`), `gp+0x3d4+4*ring` cursors, and ring stats pointer slots `0x3e901f04` and `0x3e901f18`. The fallback stats pointer slot `0x3e901f08` is decoded but not used to invent a third descriptor ring. Original ID pop uses its own selector `(word[0x3e901bb8] & 31) << 2`, same in both fixtures.
- At `0x84009e32` signed `bge s9,zero` tests descriptor `+4`: clear sign takes the no-descriptor branch, set sign continues to the call. Pop's own empty test is the next ID cursor comparison at `0x84004c78`. At `0x84009e7a` the caller compares `a0` to **exactly** `0xffffffff` after `c.li a2,-1`, not to all negative values.
- Clear-sign descriptors return `0`, retain the cursor and do not call pop or publish. Already-owned descriptors are input snapshots, not injected completions. The pair runs to `0x84009e74` before its JAL, to `0x84009e78` after the **native** pop RET but before caller classification, and to the next native boundary. A positive ticket advances the ID cursor, then caller stores replacement `+8` and `0x800` at `+4` and enters `f1ea`. The empty ID-ring fixture takes the native sentinel arm, updates the separate pop/caller miss counters, preserves the buffer word, rearms `+4`, publishes the last index, and returns `1`; ring 1 exercises wrap. That value is the caller's result, not evidence of physical completion.
- A CPU port request, completed read of fixture storage, and CPU release are logged in order at native PCs from s4. No interconnect, interrupt, device grant, engine completion or physical retirement is modeled. The only instruction substitution supplies the read-only `mhartid` input at `4c16` (s6 pattern). There is no injected ID-pop result or other software helper return. The initial outer `ra` is a harness sentinel reached by the real caller `ret`.

### Other helper boundaries (s2)

| Site → helper | Link | Handling |
|---|---|---|
| `0x84009eb6` → `0x8400f1ea` | `0x84009eba` | Stop at entry and check old buffer, low-16 length, signed old ID, descriptor `+0x10`, and stack flag pointer. |
| `0x84009f6c` → `0x84004b96` | `0x84009f70` | Decoded only: release of old ID on the `f1ea == -1` arm; no such return is supplied. |
| `0x84009f58` / `0x84009f9e` → `0x8400f1b4` | `0x84009f5c` / `0x84009fa2` | Decoded batch/tail notification sites; the single-miss case skips tail notification (processed equals failed). |
| `0x84009fb8` → `0x8400bad6` | `0x84009fbc` | Optional ordinary diagnostic flag `==1`, stopped at entry with `a0=0x96`. |

**Evidence status:** s1–s4 and s7/s8 establish the expected pins; s6 supplies the prior CSR/CPU-port observation pattern. The host reports the earlier eight tests passed. The new pair assertions are delivered for host execution, not demonstrated runs here. The cold startup observations in s8 are not runtime test results.
