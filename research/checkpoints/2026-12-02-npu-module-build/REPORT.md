# December module build and checked firmware staging

The synced source is `fc1235e` (source lock `58be060d`, Linux 6.18.64).
The December kernel is being built from scratch to get matching exports
for the radio modules. **No linked December module set or firmware image
was accepted at this observation.** [Inputs, launch identity and checks](BUILD-START.json).

## Checked firmware

The actual OpenWrt MT7996 firmware package install rule copied the checked
CODE, DATA and manifest byte-for-byte into a private root filesystem. It
failed on the expected missing DATA filename in a second, fresh staging
root; the carrier's v0.8 data did not get substituted. The previously
assembled pair still matches all 276 recorded inputs and both host
companions. Its 168 hooks and 21 components passed byte/manifest checks
again. This tests the package *install rule*, not a new RV32 build, an
APK archive, the final FIT, or a router. To repeat:

```sh
cpdir=research/checkpoints/2026-12-02-npu-module-build
python3 -B "$cpdir/pair_install.py" \
  --pair .local/npu-build-scratch/native-c2/openwrt-upgrade-20261202/checked-pair \
  --manifest-pin 9477d41f2d6af41e2968886a17dd7adb9cb035e66c21bbfb3ceb8373cdd43ad6
```

## Kernel and radio

OpenWrt prepared mac80211 backports 7.2 and mt76 `0936617d` on the synced
carrier. The first unpack lacked host `zstdcat`; the retained OpenWrt
host tool and the hash-verified archives fixed that prerequisite. The
kernel, wireless trees and retained GCC 14.4 toolchain have 104,414
inventory entries, including file hashes, modes and symlink targets.
The kernel runner gives Kbuild read-only inputs and a new C-backed ext4
output. It holds both writer locks, uses one job, a 1.5 GiB memory cap
and no swap. It rechecks its input trees before issuing a result.

At the checkpoint `w1700k-december-kernel-a.service`, invocation
`2db2b735f8eb43359094049bc511b96a`, was compiling with no OOM kill.
The complete kernel symbol table was not yet available. The wait client
is intentional. Inspect this run; do not launch another compiler:

```sh
run=.local/npu-build-scratch/native-c2/december-kernel-a
systemctl --user show w1700k-december-kernel-a.service \
  -p InvocationID -p ActiveState -p MainPID -p Result -p CPUUsageNSec
tail -n 8 "$run/build.log"
```

The radio stage uses the actual OpenWrt package flags and backport header
installation rule: 54 wireless settings, both NPU options, MT7996 and
the connac library. It does not accept the September kernel's exports
or use modpost warn-only. Nine focused tests cover the module roster,
ABI, export ownership, missing dependencies and source/receipt binding.
The reader also accepted eight real **6.18.52** modules (1,339 imports)
with their retained dependency records, and rejected the same modules
for 6.18.64. Dropping the retained hwmon export failed as expected.
These are reader controls, not December radio results. All 244 host tests passed.

Only after the kernel unit exits successfully, independently verify and
pin its result, including `vmlinux`, `Module.symvers` and both driver
modules. Run `wireless_build.py` as a **new** bounded one-job user service
with the same memory/no-swap, Nice=19, working directory and WSL interop
settings. Supply `--kernel december-kernel-a`, `--kernel-inputs` from
[the published start record](BUILD-START.json), `--kernel-receipt` with
the verified kernel result SHA-256 and `--name` with a fresh output name.
Use `--verify <wireless-result-sha256>` for separate readback. The linked
modules still need their source authority and fresh replay bound into
the world and selected FIT. No module was loaded or hardware contacted.

## Older replay

The 6.18.52 successor C terminal says `killed/TERM`, `passed=false`.
The retained profile 0 and 1 summaries, prefix hashes, ordered operations,
memory checkpoints and final hashes independently verified (6,421 positive
operations each). Profile 2 contains 754 of 6,419 positive operations,
without a profile summary or matrix result. Keep these records separate;
do not concatenate, resume them as a pass, or qualify 6.18.64 with them.
[Terminal and per-profile hashes](INTERRUPTED-C.json).
