# PPE deinit is not the external-ingress STOP acknowledgment

## What the catalogue establishes

The locked provider uses firmware **group 5 / SET (1) / deinit selector 2** (s6–s8). This is not the checked V2 STOP command on wire 9 (s1). The dispatcher anchors load the selector at offset 4, shift it by two, add the RV32 PC-relative base, load the handler at displacement 16, and call it indirectly. At `0x840060d4`, the `auipc` plus `addi` gives `0x3e90011c` modulo 2³². The load displacement locates the table at `0x3e90012c`; selector 2 uses `0x3e900134`, initialized to `0x84005eae`. Verify all five little-endian words in `[0x3e90012c,0x3e900140)`, not just a pointer found by search. This is an **initialized** table, not SRAM observed after boot.

* `0x84005eae` calls `0x84008c94` at `0x84005eb2`, restores `ra`, **sets `a0=1`** at `0x84005eb8`, and returns at `0x84005ebc` (s2). It neither passes through the helper's result nor reads a completion word after the helper returns.
* `0x84008c94` calls `0x84007c08(0)` at `0x84008c9a` then `0x840075d6(0)` at `0x84008ca0` (s3). The parent makes PPE configuration RMWs, including `0x1fb50e00` and variant-dependent `0x1fb51e00`. The first leaf changes configuration at e.g. `0x1fb50500`; the second leaf conditionally clears bit 0 at `0x1fb50f34` on the disable arm (s4–s5). These are observations about instruction effects, not a decoded silicon acknowledgment protocol.
* The conservative graph follows both sides of conditional branches. The late alternative blocks join earlier code without revisiting the test that selected them. For example, `0x84008ea0` jumps back to `0x84008d9a`, *after* the branch at `0x84008d96` that selected that arm. Repeated reads of the variant word at `0x1fb00064` are not a polling cycle. There are 466 instructions in the four scopes, three direct call sites, no recursive call, no reachable CFG cycle and no unresolved outgoing transfer in those scopes. This does not rule out hardware stalls, implicit device behavior, or waiting elsewhere in the system.

| Half-open CODE interval | Checked scope |
| --- | --- |
| `[0x84003cd6,0x84003e46)` | ISR byte equality, not an ISR execution proof |
| `[0x84005eae,0x84005ebe)` | Wrapper: 7 reachable, return `0x84005ebc` |
| `[0x840060a8,0x84006170)` | Dispatcher byte equality and SET lookup/call anchors |
| `[0x840075d6,0x8400762c)` | Leaf: 31 reachable, returns `0x8400761a`, `0x8400762a` |
| `[0x84007c08,0x84007e6c)` | Leaf: 197 reachable, returns `0x84007d94`, `0x84007e30` |
| `[0x84008c94,0x84008f6e)` | Parent: 231 reachable, returns `0x84008e70`, `0x84008ee0` |

s6–s8 record equality of these exact intervals and the initialized table for **retail vs November Q9**. The current primary identity reference in s9 is CODE `9abef96d…`, raw DATA `00cd54d8…`, PAIR file `217750e3…`; s1 is the context for the selected TX7 label. Use `build.parent_code`, `build.parent_data` and `build.primary_pair` corroborated by `primary_cross`, not s9's cold `build.code/data` or its `loader.rows.parent`. The cold build is explicitly not production-selected, and both primary/cold crosses are rejected in the hosted receipt. The W18 experiment in s1 is not the current selection either. **The catalogue does not show the current primary bytes.** The static comparison tests, rather than presumes, identity in these scopes for that pair.

### Hook inventory and comparison boundary

* **Registration (s7–s8):** separately compare `[0x84003f00,0x84003fb8)` and report exact changed-byte runs, because it is not in the six invariant intervals. The setup/store anchors at `0x84003fa0/4/8` install the dispatcher address `0x840060a8`. For the pinned historical Q9 image, the only changed bytes in the registration interval are `[0x84003f2e,0x84003f32)`: a jump to `0x84044f70`, whose checked tail materializes `0x84003f32` as the continuation and jumps to `0x84003254`. A selected image only gets a legacy-stub anchor match if its bytes actually decode to those anchors. No hook path or later live table rewrite is inferred from a similar filename or build lineage.
* **Startup (s1, s9):** compare the four bytes at the stated gate JAL site `0x8400e37a` and report whether the candidate decodes as a JAL to `0x84047000`. This anchor is separate from group 5. The integration source inventory also names two RX fences and allocator/stats detours; there are no exact sites/bodies for those in the catalogue. s9's cold overlay at `0x8400e336` to `0x84055600`, resuming at `0x8400e37a`, is a different, non-selected hook. None of this proves whole-image equality or that all hook code is on the STOP path.
* **Host (s7–s8):** optional whole-file-pinned C inputs check the known source ordering in `airoha_npu_ppe_deinit`, `airoha_ppe_deinit`, and `airoha_qdma_stop`. This does not disassemble or attest a newly linked host binary. Linked offsets below refer only to the prepared Ethernet module in s6.

## What a positive status does not establish

Normal mailbox completion says that the wrapper got control back. The forced `1` carries no epoch identity, ingress-block readback, or proof of retirement of previously admitted DMA or tunnel traffic. The configuration writes could affect actual ingress; their existence is **not proof** that all external producers are now blocked or that outstanding accesses have finished. In the retained Ethernet module the deinit `blr x1` at `0xc368` is followed by `mov x0,x21` at `0xc36c` and `airoha_npu_put` at `0xc370`. Pointer removal and the RCU join synchronize CPU readers and do not establish physical drain. The prepared Ethernet driver, not the staged NPU pool, owns FOE/stats backing (s7).

Qualification of **actual external ingress** would need an observation tied to the same admission epoch at the real producer/ingress boundary: new admissions excluded and already-admitted work retired before release. Do not substitute gate/action/CPU exclusion, IRQ masking, an empty software count, adjacent BIND/STATUS, or the previously matched 339 exchanges for that observation. s1 describes a separate natural trace around the actual checked V2 STOP callbacks and keeping five domain words separate. No such trace is reproduced, and the verifier never issues STOP or reports a new drain witness.

**Ethernet QDMA is separate.** In the pinned host module, disable is followed by TX/RX busy polling with mask `0xa`. The timeout path (`0x187c` to `0x18f4`) warns at `0x1904`, then `0x1908` jumps back to `0x18bc`, reaching TX-ring cleanup (`0x18d4` calls `0x15c4`; cleanup can reach `dma_unmap_page_attrs` at `0x1688`, s8). A warning/cleanup path is not retirement; even a successful QDMA poll would only cover that Ethernet engine, not PPE, Wi-Fi, or firmware. Neither status qualifies shared backing for release.

## Offline use

Python 3.8+, standard library only. Paths are explicit local regular files; there is no auto-discovery. No target bytes are emitted. No raw slices, arbitrary base addresses, ELF containers, user-supplied allowlists, or mixed image pairs are accepted.

```sh
python3 -B verify_ppe_ingress.py receipt --baseline EVIDENCE.json --cold-receipt COLD_PAIR.json
python3 -B verify_ppe_ingress.py static --baseline EVIDENCE.json \
    --retail-code RETAIL_CODE --retail-data RETAIL_DATA \
    --candidate-code TX7_CODE --candidate-data TX7_DATA
python3 -B -m unittest -v test_verify_ppe_ingress
```

`static` defaults to `selected-tx7`; `--candidate historical-q9` selects the older allowed pair. A complete raw comparison needs both members of each allowlisted pair; it will not fill in absent selected DATA with retail or reconstructed bytes. `--primary-pair PATH` checks only the exact whole-file SHA-256 recorded by s9, not an undocumented manifest schema. `--host-sources PROVIDER_C PPE_C ETH_C` optionally checks the three retained C source files, not linked control flow. With `--check RESULT.json`, the verifier regenerates and checks the result using the same mode and inputs. In receipt mode `raw_comparison` remains null even if metadata checks succeed. s6 is validated against the full known JSON structure (not a trust-on-first-use digest); s9 is checked only for the specified projection. Neither is elevated into a signature or live attestation.

Tests use toy instruction/data vectors and include changed JAL targets with the same set of callees, table shifts and branch-into-middle layout changes, a backward acyclic join versus a planted polling cycle, and a made-up polling/ACK claim in a receipt. Tests and raw-image verification were not run for this proposal.
