# r38721 loader, caller and raw firmware

These measurements use source lock `e4e47ec3`, the r38721 staged pair and
an actual compiled MT7996 initializer. The radio and its DMA, interrupt,
queue and MCU services remain modeled. No router was connected.

## What executed

- The [current Linux loader harness](publication.py) compiled the real
  prepared provider with address and undefined-behavior sanitizers.
  Its 60 cases passed and eight broken loader variants were rejected.
  The nominal case copied both firmware files, made 14 I/O writes and
  19 reads, and published a nonzero identity. Copied CODE was `e6bc914c`;
  published DATA was `057576b4`, distinct from the pre-loader DATA.
- The first optional 512 MiB worker was denied before any compilation:
  its reservation plus the world compiler's outstanding growth would
  spend the host reserve. At 256 MiB the exact loader suite passed.
  The generic Python-observer boot then exhausted its original 10-second
  limit. Its loader results were preserved; that boot was not counted.
- The [caller fixture](caller.py) extracted and compiled the selected
  `mt7996_wed_rro_alloc` and `mt7996_wed_rro_init` functions. It checked
  all 270 / 270 / 268 startup frames and six failure paths per profile.
  The failure cases made no hardware-activation or DMA-init call.
  The geometry uses modeled addresses checked against the freshly compiled
  W1700K DTB and actual loader-published plan.
- With the reviewed native observer, [each guest](guest.py) used the
  actual C-published bytes, reset from the real RV32 image and parked
  all eight harts under the **unchanged** 10-second boot limit. It used
  the published mailbox, refused the stale address and processed the
  real caller OPEN, first buffer publication and next enrollment. Profiles
  V3 / V3.1 / V3.1+WED passed 6 / 4 / 4 raw RPCs, respectively. The
  [independent readback](readback.py) reconstructed every reply and six
  whole-pool checks and rejected a changed reply.
  [Actual prefix](PREFIX.json); [input, artifact and host reference pins](INPUTS.json).
- The [native package and host oracle](reference.py) used the latest
  OpenWrt firmware install rule. The complete APK reproduced `080df967`
  byte-for-byte, including checked CODE/DATA and manifest; removal of
  DATA denied packaging. A separately compiled C reference regenerated
  the complete **19,261-operation expected** workload for the three
  profiles. A reference is not an execution of those operations by the NPU.

## Longer replay

[The serial worker](full_replay.py) takes that actual APK and published
pair, verifies its archive contents, freezes the helper code, then runs
one guest at a time through initialization, two full 1,025-session reset
generations and the final held CLOSE. Each completed result is independently
reconstructed before another profile is credited. MCU completion remains
modeled. A current-source raw replay is not a binding to a future world
kernel, a hardware fence, or approval to flash.

The separate `--compare-previous` control runs the **current C oracle**
against the three **r38717 guest transcripts**. It requires their known
original hashes and marks each as legacy; it cannot produce a fresh
r38721 raw execution. A new run must instead have current package, source,
caller and publication hashes. Check actual terminal markers, not only
a started unit or a complete host reference.

The [legacy control passed](LEGACY-READBACK.json): 19,261 earlier guest
operations and 114 whole-pool checks reconstructed against the newly
compiled host reference. The current-only entry point separately rejected
an actual r38717 terminal marker. This is cross-version comparison,
not a second full r38721 guest result.

The [fresh full run](FULL-START.json) was admitted as
`w1700k-e5a5-full-raw-a.service`, invocation `8128b7c8`, inputs
`e69273f6`. It freezes the helper code in its own directory, runs one
guest at a time with a 384 MiB/no-swap cap and accounts for the concurrent
world compiler's remaining anonymous memory reservation. Its first V3
OPEN (sequence 22) was independently verified from the new mailbox log.
That observation is not a terminal profile. To check a durable startup
marker later, use [frontier.py](frontier.py) with the run, profile, full
input pin, and `--progress SEQUENCE MARKER_SHA256`. Do not restart a job
because an observation timed out.

[Terminal readback](../2026-12-03-tx4-world/TERMINAL.json): profiles 0 and
1 each verified 6,421 RPCs and 38 whole-pool checks on lock `e4e47ec3`.
The backing-volume guard stopped the run before profile 2 qualified. This
was the predecessor's run, not a full tx4 replay or a hardware observation.

The independent [r38721 world compilation](../2026-12-03-selected-world/REPORT.md)
uses its own fresh kernel, radio, userspace and NPU artifacts.
