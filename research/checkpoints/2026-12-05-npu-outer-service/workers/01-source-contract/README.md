# W24 normal RX source-to-link contract

`w24_contract.py` checks the linked W24 RX **section payloads**, read-only,
using Python 3.10+ and pyelftools. `verify_rx_contract.py` is a compatibility
entry point to the same verifier. Neither module builds, loads, patches, or
executes firmware.

## Usage

Run the baseline tests with `W24_ELF` unset. The `test_*.py` files use
standard-library unittest and hand-encoded instructions and ELF32 sections
in memory. No artifact, assembler, emulator, device, credentials, or network
is needed. The receipt integration test is skipped if `W24_ELF` is unset.

```sh
python -m unittest discover -p 'test_*.py' -v

# Structural check on an existing local ELF (no identity requirement).
python w24_contract.py /path/to/outer.elf

# Check the recorded ELF identity and section receipts too.
W24_ELF=/path/to/outer.elf python w24_contract.py --actual-inputs

# Also verify the optional direct W23 parent CODE and the overlay digest.
W24_ELF=/path/to/outer.elf W24_PARENT_CODE=/path/to/parent/CODE \
    python w24_contract.py --actual-inputs
```

The CLI emits a JSON report on success and a diagnostic with nonzero exit
status on failure. For Python callers:

```python
from w24_contract import actual_inputs, verify

report = verify("/path/to/outer.elf", page_end=0x84058C00,
                dispatch_symbol="w24_dispatch", service_symbol="w24_rx_service")
for site in report["calls"]:
    print(f"{site['pc']:#010x}: {site['form']} -> {site['target']:#010x}", site["helper"])
# With W24_ELF set: report = actual_inputs()
```

`verify` takes a path or `bytes` containing the ELF. The symbol-name keywords
select the expected symbol names, not new addresses; `page_end` can narrow
but cannot widen the checked window. The report contains section extents and
hashes, selector/resume information, linked call sites (`link` is the return
PC), and static return sites. `actual_inputs` adds a `parent` result, or
`None` if `W24_PARENT_CODE` is unset. Contract failures raise `ContractError`;
file I/O failures can raise `OSError`.

## What is checked, and why

* **ELF profile (s8, s10):** Little-endian RV32 `ET_EXEC`, entry
  `0x84009da4`, three nonempty allocated RX `PROGBITS` sections only. The
  corresponding global function symbols span `.outer_entry` (4 bytes at
  `0x84009da4`), `.outer_dispatch` (20 bytes at `0x84058800`), and
  `.outer_text` (at `0x84058814`, with exclusive end at or below
  `0x84058c00`). The required external definitions are absolute and match
  the linker addresses. No dynamic linking, leftover relocations, or
  undefined symbols are allowed (apart from the ELF null symbol).
* **Selector and fallback (s9, s11; native s5:109–112):** The public word is
  `jal x0,w24_dispatch`. The dispatcher does `sltiu a4,a0,2` and branches on
  `a4 == 0` to the replay, so only unsigned `a0` equal to 0 or 1 takes the
  no-link jump to `w24_rx_service(a0,a1)`. The only pre-branch write is
  `a4`; it is not an argument of the C service. On the other edge, the
  exact displaced bytes `13 17 25 00` (`slli a4,a0,2`) overwrite `a4`
  without reading its old value, then `jal x0,0x84009da8` resumes native
  code. At that point the GPR state is the same as after the original word;
  `a0`, `a1`, `ra`, `sp`, and all other registers were untouched. No selector
  is executed for this proof.
* **C-body links (s10, s12; legacy addresses in s1 and s5):** The decoder
  checks mixed 16/32-bit instruction boundaries. A worklist follows both
  conditional edges and merges register constants at joins, treating
  caller-saved registers as unknown across helper calls. It checks the
  actual target of each `ra`-linking transfer, including `AUIPC`/`JALR`
  (signed low immediate and bit-zero clearing), not just the symbol table
  or constants resembling addresses. It requires one static site each for
  pop (`0x84004c16`), put (`0x84004b96`), empty diagnostic (`0x8400bad6`),
  and C forward (`0x84057400`); it requires **two** static C publisher sites
  (`0x84057200`, full and partial batches in s12:88–107). It rejects legacy
  handoff (`0x8400f1ea`) and publisher (`0x8400f1b4`) targets in the C body,
  unknown indirect call targets, and unexpected exits. The dispatcher’s
  native resume edge is checked separately and is not a C-body call.
* **Independent pins (s6 `build`, s7 ELF and Ghidra receipts):**
  `actual_inputs()` compares file and section SHA-256 values and section
  extents against constants transcribed from those records, then reports
  the structural findings. The Ghidra receipt binds the same three
  sections, including the 490-byte pinned C body. The verifier neither
  invokes Ghidra nor regenerates its assembly/pseudocode fingerprints.
* **Optional native-side check (s5, s6, s8):** `W24_PARENT_CODE` must be the
  direct, raw W23 flat CODE with the recorded SHA-256. The verifier locates
  one layout with the original word and native continuation, verifies the
  full zero window and both original four-byte `jal ra` caller words
  (at `0x8400ed8e` and `0x8400edd8`), and hashes a virtual overlay of only
  the three checked sections. The result must equal the recorded W24
  candidate CODE hash. No patched image is written; the native continuation
  and caller bytes stay outside the overlay. Without the parent input,
  only the ELF and its replay/target contract are checked locally.

## Limits

This is the W24 section-extraction profile from s8, not a general ELF
loader or RISC-V disassembler. The bounded instruction reader recognizes
W24-relevant RV32IMAC forms; it does not prove arbitrary callback targets,
model memory or MMIO, or prove stack/return-address integrity. It recognizes
ABI-shaped returns and assumes the allowed external helpers honor the ABI.
Static edges and site counts are not claims of branch feasibility,
termination, or that any given invocation calls a particular helper. The
checks do not recompile the source, prove full C/native equivalence, check
DATA or manifest reservations, or establish publication or admission. No
hardware access, endpoint mapping, or state changes are involved.
