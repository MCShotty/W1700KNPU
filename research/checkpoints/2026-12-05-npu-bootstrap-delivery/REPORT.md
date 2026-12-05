# W29: six ordinary bootstrap callbacks through the checked loader

The compiled Linux provider sent its actual six fixed initialization messages to the same reset-started RV32 guest for each image. All six callbacks returned to their real caller on both direct parent W28 and experimental W29. W29 replaces only the reads of an already validated local value, with no change to admission, registration, the original resource setters or production selection. The existing RX publication ordering remains in the loader-copied CODE.

## Pair and loader

[PAIR](PAIR.json) rebuilds the canonical original and candidate twice. Six disjoint public wrappers total 142 bytes. Five install an initial four-byte no-link dispatch; TXcheck keeps its original diagnostic call/link and changes six later bytes so the setter receives the real return link. Of those 26 stationary replacement bytes, 25 actually differ. The island contains 132 bytes of ABI adapters and 10 bytes of compiled readers. Across the full CODE file 147 bytes differ. Raw DATA changes only in its required CODE digest. Twenty-seven redigested structural controls were refused.

The independent [source reconstruction](SOURCE.json) matches all 142 original bytes in the shipping comparator, direct parent, and original-form ELF. [REA/Ghidra](LINKED.json) corroborated all 14 linked functions. Five entries terminate in an immediate branch: their analyzed extent is four bytes, not the entire allocated wrapper. The full TXcheck body, adapters and readers were independently analyzed. The [complete 16-byte ordering sequence](ORDERING.json) and its hook match in shipping, parent and child; the inner fence/store/fence slice is ten bytes. All earlier W25/W26/W27/W28 source sections agree on the two descendants.

[Actual checked loader](LOADER.json) and [eight separate before/copy/publication captures](LOADER_OBS.json): the candidate was accepted twice and W28 once; five mismatched or damaged inputs were refused before either destination changed. There are 48 captured buffers and eight measurement records. The candidate was never selected for shipping. [Production comparison](PRODUCTION.json) retains 23 components, 25 linked tests and the original source lock.

## Provider and guest

[PROVIDER](PROVIDER.json) matches the three relevant AArch64 bodies to the pinned relocated module. Begin at the real public provider session routine with initialized modeled Linux objects; its actual inner BL enters initialization, and its actual RET resumes the caller with the original stack and result zero. No outer mt76 PCI entry, endpoint binding or continuation past that resume is claimed. An earlier attempt to start the outer PCI function with this fixture stopped before it issued any requests.

The [continuous joined trace](DELIVERY.json) includes one ordinary discovery followed by the six real SET submissions (18, 32, 8, 23, 7, 12). The host and guest were not joined by replaying the historical six-step producer. The existing register/IRQ transport and Linux kernel services are modeled. The bus transferred the host-produced frame to the guest and returned its measured response before the next command. [Wire identity](WIRE.json) compares private, exact 12-byte provider/local/reply captures; equality does not identify their physical backing. Read widths were one byte, four words, then one byte across the six messages.

On both guests the selected binding read each pre-populated slot and made a real indirect call to that wrapper. It returned handled (1) to the original link, ran the normal finish routine, and stored reply flags 7. No registration write was seen after the loader's initial DATA publication. [ABI](ABI.json) compares every register at five measured points per callback, 30 full vectors per image. Only W29 visited the two compiled C readers; the original setter always ran with the same argument, stack, and return link. Matching these boundaries does not imply identical execution inside every function.

[TXcheck](WAIT.json) distinguishes an incoming setter argument from the value actually stored in resident state: the digests differ. The observed nonzero store agrees with its later re-read. During this transaction the guest stored its reply and returned to the bus, the bus scheduled the native delay (argument 100) and matching re-read, and only then returned the reply to the provider. The cohort reached 28,672 halfword clears. This is software timing, not an observation of device retirement.

[Host completion](HOST_COMPLETION.json) repeats the joined experiment with passive AArch64 observation and reproduces the original transcript and private-capture digests. Each command read one returned regmap status of 7, executed a real native RET with result zero and resumed its caller. The middle four requests reused the same caller link; there were three distinct command call sites, not six. Each command visited the delay primitive ten times. No ARM CPU instruction read the 12-byte shared source between bus return and command-caller resume. This last statement excludes modeled kernel copies and says nothing about other intervals or physical memory.

## Separate reset

[BOOT](BOOT.json) uses the old fixed fixture in two separate full-reset runs, not the host invocation above. W28 and W29 matched all 2,048 IDs, 2,048 regular limit reads, 8,192 descriptor events, inherited initializer stores and worker state. All eight harts parked with admission closed in both samples. W29 alone made the six new C reads. Only nominal requests ran. The original full historical projection and five-sample default remain unchanged.

The earlier compiled [cold probe](../2026-12-03-cold-probe/REPORT.md) independently produced the same six frame digests. The subsequent [TX5P1](../2026-12-03-tx5-cold-inflight/REPORT.md) had wider Linux coverage but used scripted setup specifically at this bootstrap boundary. Neither is a substitute for the current continuous measurement.

## Workers and reproduction

[Twelve distinct direct OpenAI workers](WORKERS.json) used `gpt-6.2-sol` with reasoning `max`. The wrapper and integration assignments resumed after output truncation and a transport interruption; only responses with service-issued identifiers and the requested model/effort are counted. [Per-role local tests](QUALIFIED.json) and [artifact checks](CHECKS.json) are run independently in isolated, networkless environments. Raw firmware, device backups, private register/packet files and private API receipts are not published.

The final histories contain 197 confirmed Responses API responses: 195 completed and two output-limited. All 12 assignments finished. The independent local worker suite ran 164 tests without skips, including the supplemental compiled-host and scope checks. The repository suite passed 678 tests, including 11 portable W29 regressions.

From the canonical WSL checkout, with the private pinned parent inputs and XDG runtime available:

```sh
repo=$(git rev-parse --show-toplevel)
export PYTHONPATH="$repo/tools:$repo/tests:$repo/tests/npu:$repo/.local/npu-reset/python-lib"
cd "$repo/research/checkpoints/2026-12-05-npu-bootstrap-delivery"
python3 -B delivery_pair.py --export
python3 -B delivery_evidence.py loader --export
python3 -B delivery_evidence.py prepost --export
python3 -B delivery_evidence.py source --export
python3 -B delivery_evidence.py ordering
python3 -B delivery_evidence.py production
python3 -B provider_run.py --export
python3 -B calling_evidence.py provider --export
python3 -B calling_evidence.py measurements
python3 -B host_completion.py
python3 -B cold_parity.py
python3 -B delivery_workers.py qa
```

Use the export switches on fresh private destinations; omit them when rechecking existing captures. `delivery_evidence.py linked --bundle PATH` rechecks the private REA bundle. [Portable tests](../../../tests/test_npu_bootstrap_delivery.py) require neither original binaries nor a board.

Next: the still-native software setter bookkeeping and current outer mt76 caller. Physical engine/IRQ and buffer ownership, natural admission, FIT, board boot, and bidirectional client qualification remain independent. Nothing was flashed, and the shipping image was not changed.
