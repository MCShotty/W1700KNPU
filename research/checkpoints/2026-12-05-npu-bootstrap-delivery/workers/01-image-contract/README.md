# W29 RV32 image contract

`contract.validate(elf, parent, child)` is a read-only, standard-library Python 3.10+ library. It takes three byte buffers (`bytes`, `bytearray`, or `memoryview`): the linked candidate ELF, direct W28 parent raw CODE, and candidate raw CODE. A mismatch raises `contract.ContractError`; success returns an immutable `ValidationResult`. The library does not invoke a toolchain, load an ELF, or modify any image.

For software artifacts already available locally, the role mapping is:

```python
import os
from pathlib import Path
from contract import validate

result = validate(*(Path(os.environ[key]).read_bytes() for key in (
    "W29_ELF", "W29_PARENT_CODE", "W29_CHILD_CODE",
)))
print(result.public_bytes, result.changed_code_bytes)
```

`W29_STOCK_ELF` is not the candidate and `W29_SHIPPING_CODE` is not the direct parent. There is no digest override in the API. The parent is pinned to `7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c`.

## Fixed public contract

| Request / wrapper | Public start | Length | Original native call | Native implementation | Original native return PC |
| --- | --- | ---: | --- | --- | --- |
| 18 / band0 | `0x8400ff88` | 20 | `0x8400ff90` | `0x8400dcc0` | `0x8400ff94` |
| 32 / txcheck | `0x8400fb84` | 48 | `0x8400fba6` | `0x8400e30e` | `0x8400fbaa` |
| 8 / pkt | `0x8400febe` | 18 | `0x8400fec4` | `0x8400dbbe` | `0x8400fec8` |
| 23 / txpkt | `0x8400fb2e` | 18 | `0x8400fb34` | `0x8400e2bc` | `0x8400fb38` |
| 7 / ba | `0x8400feac` | 18 | `0x8400feb2` | `0x8400dc0e` | `0x8400feb6` |
| 12 / force | `0x8400ff0c` | 20 | `0x8400ff14` | `0x8400dace` | `0x8400ff18` |

- **Five plain wrappers:** Only the first four bytes may differ. They must be one 32-bit `jal x0` to the corresponding `w29_*_route` start. The route calls the byte reader for band0/force or word reader for pkt/txpkt/ba and transfers without link to `entry+4`. The symbolic exit state must match the displaced instructions, including the three compressed stack decrements. The five original 32-bit native calls and their surrounding code are compared byte-for-byte.
- **TXcheck:** The diagnostic call at `0x8400fba0` is retained, with link `0x8400fba4`. The latter PC must hold the two-byte `c.mv a0,s0`, followed at `0x8400fba6` by a 32-bit `jal ra` to `w29_txcheck_route`. A `jal ra` straight to the old implementation does not qualify. The route calls the word reader once, restores the transport's actual `ra = 0x8400fbaa`, and transfers without link to `0x8400e30e` with the native argument and register state. The wrapper outside those six bytes is retained.
- **Boundaries:** Both parent and candidate public bodies are walked in 16-/32-bit instruction parcels. In particular, neither `0x8400fba6` nor another PC that is 2 modulo 4 is rounded. Dispatches, original calls, and continuation PCs must be actual instruction starts.

## ELF, islands, and delta

The accepted input profile is a linked little-endian RV32 `ET_EXEC` with ordinary section numbering and a static symbol table. Nonempty allocated sections must be file-backed, nonwritable executable sections, disjoint in address space. There must be one exact-size section at each public start above (142 bytes total); section names are not guessed. Other nonempty allocated sections must fit in `[0x8405c000, 0x8405c800)`, which is checked for zero bytes in the parent. The six route symbols and `w29_read_byte` / `w29_read_word` must uniquely identify disjoint, sized instruction spans within those island sections. Within an island section only zero fill and canonical 16-/32-bit NOPs are accepted outside those spans.

Every mapped byte is compared at `section_address - 0x84000000`, not a program-header physical address or ELF file offset. All bytes outside the mapped sections must match the parent, including intervening public gaps, unmapped parts of the reservation, and the raw CODE tail. The images must be the same length. The report gives actual differing-byte counts, separately for public and island sections; a byte in a replacement instruction need not have changed. Per-wrapper output distinguishes `island_exit_pc` (plain continuation or TXcheck implementation entry) from `native_return_pc` and the TXcheck `diagnostic_return_pc`.

The island check is a deliberately small **static** RV32I/C proof, not general emulation. It models GPRs, private word spills, the architectural link width of a call, and a symbolic payload value. A reader must return exactly one correctly sized load from the snapshot at offset 8; stores and further calls in readers are refused. Routes may save/restore registers in their own frame, call the designated reader once, and take only the fixed terminal transfer. Indirect transfers must resolve from the proved state (e.g. a linked `auipc`/`jalr` call). A conditional branch or an unsupported instruction is a refusal, not a guessed path. The proof assumes ordinary non-faulting, aligned accesses, a valid private stack, and a stable validated snapshot disjoint from scratch spills. It does not claim equality of discarded scratch-stack bytes, analyze native inner implementations, or apply relocations.

## Tests and provenance

```sh
python3 -m unittest -v test_contract
```

The fixtures are independently constructed synthetic ELF sections and CODE buffers, not excerpts of project firmware. The test helper substitutes only the known synthetic parent identity. Controls include matched ELF/child edits (so an ELF/raw equality check alone cannot credit them), incomplete or desynchronized public spans, link changes, a lookalike JAL inside an instruction, wrong reader and lost-RA/SP controls, island bounds and overlaps, extra gap/tail bytes, and malformed ELF metadata.

**Observed:** `s1:3,5–12,16` supplies the direct parent, CODE base, six spans and transports, island reservation, and software artifact roles. `s2:3,183` corroborates the W28 CODE identity. The W28 delta in `s2:5` is not a W29 expected delta. The statements about the W28 window being unreserved come from `s1`; the validator verifies zeros, not allocation ownership.

**Derived / unverified:** Return PCs are derived from the verified instruction starts and sizes. The accepted ELF form and restricted island instruction profile are implementation choices, not observations of actual W29 linker output. The actual W29 ELF/CODE bytes were not inspected here, and neither the tests nor a local artifact validation were run. Passing this contract would establish only the specified nominal software image properties, not message delivery, implementation execution, retirement, or any hardware correspondence.
