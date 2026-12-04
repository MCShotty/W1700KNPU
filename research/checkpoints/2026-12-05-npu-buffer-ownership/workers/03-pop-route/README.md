# W20 → W22 startup pop route verifier

`pop_route.py` is a standalone, read-only Python 3 verifier. It uses the standard library, does not invoke the original composer or a disassembler, and returns metadata only. `test_pop_route.py` is a `unittest` suite. No raw image bytes are included in these files or emitted by the verifier.

## Run locally

Run `python3 -m unittest -v`. The generated-fixture tests need no inputs. For the W20 tests set the first four variables below; for the real W22 test set all seven. Each variable points to a local file. An omitted group is skipped; a partially supplied group fails.

| Variable | File |
| --- | --- |
| `W22_PARENT` | Experimental W20 raw CODE |
| `W22_PARENT_DATA` | Experimental W20 **raw** DATA |
| `W22_PARENT_ELF` | Exact linked W20 `startup.elf` (s1, s2) |
| `W22_SELECTED_MANIFEST` | Selected layout manifest pinned in s4 |
| `W22_CHILD` | W22 raw CODE pinned in s8 |
| `W22_CHILD_RAW_DATA` | W22 **raw** DATA pinned in s8, not the loader's runtime view |
| `W22_CHILD_ELF` | W22 linked ELF pinned in s8, with `.id_pop` and `.pop_target` |

`verify_parent(code, data, elf, selected_manifest)` checks W20, compares its five allocated sections to raw CODE, and derives the setup interval from the ELF function symbol. `compare_candidate(parent_code, parent_data, parent_elf, selected_manifest, candidate_code, candidate_data, body, *, body_addr=0x84057000)` checks the structural delta without using the candidate CODE SHA as an acceptance predicate. Supply the separate, reviewed body bytes: the API checks the fixed s8 body SHA rather than trusting a caller-provided digest. `verify_w22(parent_code, parent_data, parent_elf, selected_manifest, child_code, child_data, child_elf)` is the receipt-specific entry point. It pins the known child inputs and uses only the pinned ELF for its body reference. It also checks `.pop_target` against the four bytes at the raw selector site. Failed checks raise `VerificationError` without dumping input contents.

## Checked contract

- W20 `s2` reaches the selector as `0x84005000`. The scan separately resolves `s2 + 512` to the general getter `0x84005200` and `s2 - 1804` to logging `0x840048f4`. The report gives the actual definition, materialization and call PCs when local inputs are run. At `0x84055bf2`, `addi s9,s2,-1002` is the sole non-restore definition of `s9` and feeds the startup pop at `0x84004c16` (s1, s5).
- W22 selects the page with a four-byte `lui s9` at the same site. `c.jalr s9` at `0x84055c32` still links to `0x84055c34`; neither instruction at the call nor the continuation may change. The distinct runtime call at `0x84009e74` remains a direct `jal ra` to `0x84004c16`, with continuation `0x84009e78` (s6, s7).
- Check **all** of `[0x84057000,0x84058000)` for both zero parent bytes and no intersection with either manifest interval list. The abandoned page at `0x84056000` intersects the headers component's `.text` (`[0x84056000,0x840561be)` per s8). There is no manifest exemption for headers or a body that would only occupy part of a page.
- Only CODE spans `[0x84055bf2,0x84055bf6)` and `[0x84057000,0x84057090)` are admitted. All other CODE bytes, including the rest of the page, runtime caller, original pop body, allocator/stats routes and gate, are compared. Raw DATA must contain SHA-256 of the entire paired CODE in `[25664,25696)` and match elsewhere (s3, s4). Even a correctly re-digested unrelated change fails.

The actual-pair path requires the independently pinned ELF. A raw-only call to the structural API cannot distinguish a byte-identical copy from the same reviewed body, but copying a changed body from a candidate cannot satisfy the independent pin. Tests include that substitution, stale/mixed DATA, the real occupied headers page, a misplaced body in a generated empty page, and all redigested refusal locations recorded in s8.

**Evidence versus execution:** s1, s2, s4 and s8 publish the layouts and identities; the host confirmed the old-page refusal and corrected page. The revised suite has not been run here. Its checks are offline format, route and byte-delta checks, not a body-equivalence, interconnect, loader, device or production-selection test.
