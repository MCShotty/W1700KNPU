# Closed-reset primary RX observations

Keep the proposal files together outside `/tmp`. These are two independent replays, not two names for one proof:

| CLI | Input to the fresh VM | Receipt binding |
| --- | --- | --- |
| `observe_primary_cold.py` | Existing checked stage publication from `stage_build.published`; the primary entry is still native | Reproduce `STAGE_BOOT.json` byte-for-byte in the same observed run and record its SHA-256 |
| `primary_cold_candidate.py` | New primary CODE and runtime DATA from `primary_build.published` through the checked C-loader harness | Reproduce `PRIMARY_PAIR.json` byte-for-byte and bind its candidate loader row to the returned and copied bytes. Does not read `STAGE_BOOT.json` or call the stage receipt runner. |

The candidate shares the project's registered reset observers and unmodified `native_boot` with the stage replay. It independently checks inherited link metadata against the `STAGE_PAIR.json` hash in the new pair receipt, checks the selected gate sites, and observes both linked bodies. Sharing code or a native event ID does not make the publications or execution receipts interchangeable. Neither CLI accepts cached input bytes, a raw pair, an isolated routine report, or the other CLI's receipt as its proof.

## Run

Use the qualified checkout, not a copy of just the JSONs. Real replays require Linux with a working user `systemd-run`, cgroup v2 memory/swap limits, `taskset`, and `bwrap` user/PID/network namespaces; Python 3.10+ with the project's Unicorn RV32 and pyelftools dependencies; the checkpoint reader, ingress, delivery and reset harness; and the project's existing source-locked build tools (clang/RV32 and lld) and checked C-loader test build. The candidate also requires the primary checkpoint and source files used by `primary_build.py`. Keep the checkout, proposal scripts and Python interpreter outside the sandbox's `/tmp`. The launchers use the existing read-only, offline, single-CPU, resource-bounded sandbox; there is no unsandboxed replay fallback.

From the proposal directory, with `ROOT` set to the absolute checkout path:

```sh
# Stdlib-only tests; does not compile or emulate firmware.
python3 -B -m unittest -v test_primary_cold

# Also run each actual checked-loader/VM replay once.
PRIMARY_COLD_ROOT="$ROOT" python3 -B -m unittest -v test_primary_cold

# Independently produce private receipts. Each named file must be new.
umask 077
python3 -B observe_primary_cold.py --root "$ROOT" --write stage-cold.json
python3 -B primary_cold_candidate.py --root "$ROOT" --write new-primary-cold.json

# Each comparison reruns its own publication and reset before comparing bytes.
python3 -B observe_primary_cold.py --root "$ROOT" --compare stage-cold.json
python3 -B primary_cold_candidate.py --root "$ROOT" --compare new-primary-cold.json
```

Omit `--write` and `--compare` to print the fresh receipt only. As Python modules, both CLIs expose `run(root)` for the same sandboxed replay and return a receipt dictionary. `--write` opens only a new file; it does not update either archived checkpoint.

## What to check

The true calls to the primary entry are `0x8400e500` and `0x8400e510`. The separately recorded `e4e0`/`e4ea` observations are the earlier worker checkpoints labeled `primary0`/`primary1` in the stage trace. The candidate also observes the replaced entry `0x8400a3f6`, the entire new linked body starting at `0x84055200`, and the stage detour and its linked body. The extra hooks count instructions from before native reset through the closed control exchange. Success requires zero hits at those sites/ranges and five native samples with all eight harts parked and admission zero. Copies are checked before reset, and watched code is checked again after the exchange. No post-copy ELF mapping, READY/admission override, forced IRQ, or device access is part of either replay.

The default tests use only synthetic bytes and hook dispatch. The integration tests and conclusions about the candidate's actual closed reset remain unverified until they are run in the qualified checkout. Even successful results are evidence for this closed emulator window only, not service execution, physical traffic, or installation eligibility.
