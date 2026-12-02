# Selected r38721 world

The source lock is `e4e47ec3`. [Inputs](INPUTS.json) distinguish the real
checked firmware, the public source cache and the isolated world preparation
from a completed or flashable image.

- The actual OpenWrt tools, toolchain, package and target download goals
  reached 48, 6, 73 and 1 rules respectively. The [offline discovery](world_inputs.py)
  substituted only the download action inside a private source overlay.
  All 123 distinct archives had an authoritative recipe SHA-256. The
  [separate cache](source_cache.py) authenticated 84 existing files and
  fetched 39 from the public OpenWrt mirror. It checked all 1,334,316,556
  bytes again; it did not change or trust the names of existing cache files.
- A [new RV32 compile](world_pair.py) started with the historical output
  hidden. It compiled and compared 21 distinct component ELFs and both host
  fixtures, and checked 274 project inputs. The full CODE, DATA and
  manifest matched; the normal native stager independently validated and
  installed all three for the current world.
- The [new world source](world_tree.py) was prepared from six pinned local
  public Git repositories with networking disabled. The resolved board
  config matched exactly. The process ran as the ordinary user, with only
  loopback and without the host's home, Windows drives or device nodes.
  No older target binaries, packages or signing keys were imported.
- The first build probe rejected a toolchain *directory* made by normal
  defconfig. Inspection showed two links, empty directories and a single
  unconfigured metadata file. The revised check verifies that exact roster,
  link targets and metadata digest, and rejects a stale library or changed
  compiler metadata. The second probe verified private overlay writes, the
  read-only source cache and firmware, and all 26 members of the fresh
  RV32 core archive. Eight focused admission/cache tests passed.

## Full build

[The world driver](world_build.py) requires a prepared-tree receipt plus
the exact public cache and staged-pair receipts. It uses one job, a 1.5 GiB
cgroup, no swap and a 2 GiB RAM reserve at admission. It guards both physical
backing volumes while the compiler runs, allows at most 36 GiB of additional
usage and stops its own build before exhausting the recovery reserve.
It freezes a source inventory, verifies the freshly compiled core, and uses
the unmodified OpenWrt `download` and `world` goals in the isolated build.
No previous toolchain, module set or rootfs satisfies a build step.

Use the actual service state and its named invocation to distinguish a
running process from terminal success. The self-contained output is under
`.local/npu-build-scratch/native-c2/dec03-e5a5-audit/selected-world/world-a`
from the usual WSL checkout. The [terminal FIT checker](world_fit.py)
requires the selected profile and FIT hashes, the world's kernel and
five freshly generated modules, board/memory configuration, the checked
firmware/manifest, and the actual selected wireless userspace. Neither a
partial stage nor a matching source alone passes. Even a complete offline
world does not verify physical boot, DMA retirement or real-client offload.

The [actual launch](WORLD-START.json) used invocation `d61e036b` of
`w1700k-e5a5-world-a.service`. Its frozen lower has 40,410 entries.
Both the real core build and the unmodified `download` target passed,
and a live `make -j1 ... world` was verified in that unit. This recorded
observation is not a terminal result. A separate [raw firmware check](../2026-12-03-r38721-runtime/REPORT.md)
uses the newly compiled r38721 pair while the image builds.

## Predecessor

The r38719 radio and package producer finished. An [independent postflight](verify_previous.py)
reopened its matching kernel and radio and repeated package extraction and
dependency checks. [Receipt](PREVIOUS-PRODUCER.json): 38 native APKs,
39 extracted modules, 15 core modules in load order, eight prerequisite
archives and no unqualified direct external dependency. No module loaded.
This closes that r38719 gate, not r38721 image or physical qualification.
