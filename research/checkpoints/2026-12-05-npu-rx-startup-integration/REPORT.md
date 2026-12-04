# RX startup through the checked loader

The experimental child of the [three-initializer pair](../2026-12-05-cold-init-leaves/REPORT.md)
now executes the [W19 sources](../2026-12-05-npu-startup-workers/REPORT.md) on the normal
emulated reset path. Four C routines occupy 696 new RV32 bytes at `0x84055b00`.
Two return-address-sensitive routines are assembled from symbolic source, byte-for-byte
at their original addresses. The shipping r7/TX7 selection and source lock did not change.

## What the loader missed

The [808-byte draft](DRAFT_PAIR.json) loaded successfully twice. On a [fresh reset](DRAFT_BOOT.json)
its first ID 1 allocation went to the original fallback, not the checked allocator: moving
the caller moved the real return address. This is a rejected experiment, not a second candidate.
The current [source](../../../firmware/npu/rx-startup/) leaves both JALs to the getter
in place. The real links are `0x8400b932` and `0x8400bab8`. No forged return address,
change to the dispatcher's caller list, or replacement of the fallback is needed.

| Source | Size | Placement in the corrected pair |
| --- | ---: | --- |
| ID-ring initializer | 70 | New C body |
| Two-ring RX setup | 416 | New C body |
| ROM ring lookup | 108 | New C body, two call sites |
| General fill | 102 | New C body |
| Base publication | 38 | Original `0x8400b928`, reconstructed assembly |
| Strided initialization | 40 | Original `0x8400baae`, reconstructed assembly |

The [pair and loader receipt](PAIR.json) records five changed calls and two stationary ones.
The corrected CODE SHA-256 is `9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e`.
Outside the allowed CODE windows the bytes match the parent; raw DATA differs only at its CODE digest.
The checked C loader accepted the pair twice and refused five mixed or corrupt combinations before any copy or device I/O.
Eight separately re-digested, out-of-contract changes were also refused by the composition verifier.
The [independent ELF/raw audit](ARTIFACT_AUDIT.json) and [Ghidra check](GHIDRA.json) pin the linked evidence.

## What actually ran

Two [freshly reset emulated owners](BOOT.json), using loader-published parent and child bytes, took
the same checked/fallback decisions. Both cleared 256 KiB with 65,536 ordered word stores, constructed
8,192 IDs, and used the real original ID pop to issue IDs 0 through 2,047. The 8,192 descriptor events
matched in order, including both 1,024-slot ring publications. Mode 2 requested checked ID 11; the
two selected statistics detours remained intact but were not taken on this boot path. Both owners
reached the unchanged gate at `0x84047000`; all eight harts parked without an observer-driven release.

[Ten isolated RX schedules](ACTUAL_RX.json) cover refusals, a fully refused ring, dirty state, delay
and counter wrap. [Six auxiliary-handler schedules](ACTUAL_AUX.json) are CPU comparisons, not live IRQs.
[Forty native-vs-C ID-pop cases](ID_POP.json) separate an occupied signed `0xffff` from an empty return:
the numeric result alone is ambiguous. The proposed ID pop is not in the image. Its lock model does
not establish simultaneous-hart exclusion. The [PPE configuration runs](PPE_NATIVE.json) compare
14 inputs each on retail, selected TX7 and this candidate; configuration is not retirement.

A separate [selected early STOP capture](STOP_OWNER.json) matched all ten replies against the
[previous 339-exchange owner](../2026-12-04-npu-cold-admission/GATE_OWNER.json) and stopped before
exchange 11. Exchange 9 closed already-closed CPU admission and returned the existing epoch; it did
not write a drain word. The [host-side projection](ACTUAL_HOST.json) and [second cohort](../2026-12-05-npu-ingress-workers/REPORT.md)
keep that result separate from host joins, radio-side polls and physical engine ownership.

## Workers and reproduction

[Twelve direct OpenAI API workers](WORKERS.json) used `gpt-6.2-sol` with `max` reasoning.
All submitted; two roles submitted corrected versions (98 confirmed responses including the corrections).
[Independent QA](QUALIFIED.json) ran 102 Python tests without skips and hosted plus freestanding
RV32 builds for both C roles. [Integration deltas](INTEGRATIONS.json) record the corrections to
the STOP decoder's sequence/boot word order and host schedule attribution. The repository suite
passed 598 tests, including 11 new checks that bind these results to the independent evidence.

On a clean prepared Linux checkout, first publish both pairs into new private runtime directories.
With this directory as the working directory and the project's normal Python dependencies available:

```sh
python3 -B startup_pair.py --draft --export "$XDG_RUNTIME_DIR/w1700k-rx-integrated-20"
python3 -B startup_pair.py --export "$XDG_RUNTIME_DIR/w1700k-rx-integrated-20-final"
python3 -B draft_boot.py
python3 -B startup_reset.py
python3 -B artifact_audit.py
```

Run the reset replays sequentially on a quiet CPU: the entitlement and wall-time guard remain
active while the interpreter observes the full parent memory clear. A wall-time timeout is not a pass.
The export commands refuse to overwrite existing directories. Without `--export` the pair
commands just rebuild and check the original receipts. The draft receipt cannot be overwritten via the CLI.
`actual_cases.py` accepts `rx`, `aux` or `host`. `worker_qa.py integration qa` requalifies the
submitted sources in isolation. No raw CODE/DATA, linked binaries or private device inputs are published.
