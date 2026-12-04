# Offline gather rollover verifier

Requires Python 3 and Unicorn 2 for native runs. With the coordinator's
`stage_build` on `PYTHONPATH`, run `python -B gather_rollover.py --case held`
(default). The CLI uses `build(tmp)` in a fresh temporary directory, checks
that the reader and selected raw CODE agree on the original staging slice,
and records CODE and mapped-page hashes. It uses synthetic RAM, not raw or
provisioned firmware DATA. Alternatively call `verify_native(reader_raw[0],
case='held')` with trusted native CODE from the coordinator. Instruction pins
are layout checks, not authentication of an arbitrary caller-supplied image.

| Case | Fixed budget | Required native observation |
|---|---:|---|
| `held` | 65535 | Four completed misses and the next probe, last unposted |
| `late` | 65535 | Same held cut, then owner post and valid gather join |
| `timeout` | 1 | Backedge at equality, timeout on miss 2 |
| `edge` (long) | 65534 | Backedge on miss 65534, timeout on miss 65535 |
| `full` (long) | 65535 | Miss 65535 (`a0=65535`) and miss 65536 (`a0=0`), both followed by the real backedge; then owner post and valid join |

For `full`, `+0x9c` is 65537 at the held cut and 65538 at the valid join.
The cursor stays at 127. The verifier stops before retire/publish; it makes no
claim of delivery, scheduler return, admission, or boot. A timer/fault or an
incomplete trace raises an error, never a held or wrap verdict. The long cases
are explicit opt-ins: the full wrap alone takes 1,966,080,000 guest countdown
instructions. Hooks are only at the probe and the post-delay compare, with
sparse retained samples. `--seconds` bounds the emulator (180s default for
long cases, 5s for short ones, 300s maximum); a parent watchdog adds 5s for
child startup/exit. This bound is for emulation, not the coordinator build.

## Portable proof (not a native observation)

From s3 `e53e`, the miss count starts at zero. On an unowned poll,
`e5c4..e5dc` computes `m'=(m+1)&0xffff`, runs the real 10,000-step
subtract/store/branch delay, loads budget `B` as a halfword, and continues iff
`m' <= B` unsigned. The accepted-nonlast path `e546..e59c` leaves `m` intact
and compares it with a fresh budget read. For fixed `B < 65535` and a pending
last, the first `B` misses continue and miss `B+1` times out without wrapping.
At fixed `B=65535` every u16 value passes, including 65535 and the next zero.
This proves absence of a **budget-triggered** exit, not absence of an exit if
the producer posts or changes the inputs. The s4 C model instead returns its
unsupported-wrap sentinel before the would-wrap delay; it is not native wrap
evidence.

Run `python -B -m unittest -v test_gather_rollover` for the arithmetic and
checker tests. Their transcripts are fabricated; they require neither an
image nor Unicorn and cannot establish any native observation. Neither these
tests nor the native verifier were run for this proposal.
