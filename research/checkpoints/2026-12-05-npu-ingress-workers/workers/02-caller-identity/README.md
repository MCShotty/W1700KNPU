# Selected allocator caller-binding audit

This is a private, offline verifier for two registered links into `0x84005200`. It puts no code or data into a loader image. It does not exercise a board or execute an allocator destination. **No runs of this proposal are claimed.**

| Anchor | Reviewed original link PC | Natural `ra` | Required `a0` (hart-0 type pair) | Expected original / draft / same-address |
|---|---:|---:|---:|---|
| `b928` | `0x8400b92e` | `0x8400b932` | `0x01` | checked / fallback / checked |
| `baae` | `0x8400bab4` | `0x8400bab8` | `0x19` | checked / fallback / checked |

The first two numeric columns come from the linked-instruction listings in s2/s3 and the architectural length of their `jal ra` instructions. The type pairs and checked/fallback tail semantics are reviewed in s4–s5. The expected routes are assertions, not reported executions.

## Local use

Dependencies: Python 3.9+, `pyelftools`, Unicorn with RV32 support (as used in s6), and a local RV32-capable `clang` / `ld.lld` for the source comparison. Use the existing local artifacts identified by the pins; no input digest is configurable. `--ld-path` can select a local `ld.lld` if needed.

```sh
python3 selected_caller_audit.py --selected-code "$SELECTED_CODE" \
    --draft-code "$DRAFT_CODE" --draft-elf "$DRAFT_ELF" > caller-binding.json
python3 selected_caller_audit.py --selected-code "$SELECTED_CODE" \
    --draft-code "$DRAFT_CODE" --draft-elf "$DRAFT_ELF" --check caller-binding.json
python3 -m unittest -v test_selected_caller_audit.py
AUDIT_SELECTED_CODE="$SELECTED_CODE" AUDIT_DRAFT_CODE="$DRAFT_CODE" \
    AUDIT_DRAFT_ELF="$DRAFT_ELF" python3 -m unittest -v test_selected_caller_audit.PinnedArtifactsTests
```

- `--selected-code`: raw payload at `0x84000000` per s8 `pre.code`, SHA-256 `27be4217…`, also s7 `parent_code`. This is the scope of “selected” here, not a production attestation.
- `--draft-code`: raw s7 `build.code`, `196a123f…`. Do not substitute a wrapped loader blob or s7 `loader.rows.parent.code`.
- `--draft-elf`: s7 `build.elf`, `dcc9d46d…`. Its symbols locate **relocated** functions, and its executable section bytes at the linked VMAs must agree with draft raw CODE. The active guard is read from selected CODE, not assumed to be present in either of the overlay ELF symbol tables.

`--check` reruns the exact audit before comparing canonical report bytes. It neither parses a trace submitted as input nor accepts a caller PC, relocation, link register, allowlist, type, or digest asserted in a report. A matching report is reproducibility evidence, not remote attestation. The real-artifact unittest is skipped if local inputs are not configured; synthetic tests cannot substitute for it.

## Assertion boundaries

1. **Real links.** Bind the draft symbols to their exact section, ELF load map and raw CODE. Decode the registered outer `.cold_leaf` AUIPC/JALR edges and verify they target the wrappers. Those are not the allocator calls. Decode each wrapper's first linking transfer at instruction boundaries, proving the direct or resolved indirect destination, architectural link register, natural return *from that transfer*, and type materialization. For example, an AUIPC/JALR return follows the JALR, not the AUIPC. ELF relocations and textual call rows are not applied as evidence. Unsupported shapes fail closed.
2. **Actual selected guard.** Decode the existing entry detour and every exact `ra` equality in order, including the separate callback arms. Require the original fallback replay and `0x84005204` resume. Require draft bytes to preserve the detour, dispatcher, and the immediate destination entries used as stop markers. Compare the statically decoded path to Unicorn's actual sequence from each registered routine entry, checking the observed RA, type, comparison operands and checked `a1` handoff (or fallback `a4 = 0x80`). The CPU starts at the caller with only a private stack set up. Code is read/execute only and only the audited path can execute. It stops **before** the checked or fallback destination instruction.
3. **Genuine same-address comparison.** Assemble `caller_rebuild.S` and link `caller_rebuild.ld` only into a temporary ELF. Require whole-function byte equality, VMAs included, then replay the rebuilt bytes and require the complete trace to equal the original trace. `baae`'s terminal return form is selected from the pinned native bytes because s3 prints `ret` without a width. No reinstallation or rewriting of selected code is done.

The two registered links are the domain of this audit, not a claim about all getter callers. `checked` means the selected RA guard took the checked tail and handed off the original typed pair. The C lifetime/ownership/service predicates, allocation, caller continuations and any real return from the allocator are out of scope. No IRQ, MMIO, mailbox delivery, READY, host publication or other hardware behavior is modeled. s7's reported Linux loader acceptance and s8's reset observations do not prove a checked allocator handoff. The concrete relocated inner call PCs/RAs and bitwise rebuild results must come from a local run on the pinned inputs; none are asserted here.
