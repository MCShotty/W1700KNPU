# tx4 upstream sync and full-image build

## Source and project history

The [upstream comparison](../../../docs/NONOC_MERGE.md) was repeated against
the prepared tx4 source, not a predecessor. It separates official source,
the shipped W1700K snapshot, the board-specific carrier and the two GitHub
PRs. All upstream pins were already current. Only the project goes on top;
do not merge an unrelated OpenWrt repository into this integration repository.

The [Wi-Fi receipt](WIFI-SYNC.json) distinguishes byte-identical allocator
and ACL files from the missing service and caller integration. The
[reference replay](wifi_compare.py) exercised eight real allocator behaviors
with modeled PHY/sysfs, an empty interface list, and logging. Existing tx4
hostapd code separately passed 32 transaction cases (1,195 assertions,
seven rejected mutations) and 24 membership cases (three rejected mutations).
These results identify what the upstream mechanism can replace and establish
the behaviors its eventual migration needs to preserve; no radio was used.

## Why the old compiler stopped

The tx1 world and its tx3 waiter both exited with status 1 at 03:08:57 UTC.
The tx1 `world.log` ended with `tools/lz4` failing to fetch its archive
from the network-disabled build, after its aggregate `download` target had
succeeded. The tx3 waiter correctly withheld its child without a parent
FIT. Neither worker was canceled, restarted or retagged. This failure was
not the earlier out-of-memory failure.

## Corrected source inputs

The [source closure](source_closure.py) reads GNU make's selected dependency
graph, follows the recursive OpenWrt stamp recipes, and asks each selected
compile directory and build variant for its registered download metadata.
The metadata query has no network and invokes no compilers. On the actual
tx4 configuration, 227 compile recipes selected 163 distinct archives.
The four aggregate download goals omitted 51 recipe selections and 40
distinct archives, including LZ4, Go bootstrap sources, and the Arm
toolchain used for boot firmware. The probe checks that each selected
compile recipe had a corresponding observed source query.

[Authenticated cache receipt](SOURCE-CACHE.json): all 123 parent archives
are reused via same-filesystem hard links without writing their contents;
385,622,399 bytes were added across 40 verified archives. The compiler
receives the 163-file cache as a read-only mount, not network access.
Unpinned or conflicting hashes, unexpected files and modified bytes are
rejected. This covers registered OpenWrt sources, not the outcome of a
future compiler or a guarantee that arbitrary package code will never
attempt an additional fetch.

## Build start

The [observed tx4 build](WORLD-START.json) is
`w1700k-tx4-world-a.service`, invocation `3ccce552`, frozen checkout
`8736683a`. The real build namespace read back all 163 archives and the
selected CODE, DATA and manifest. The probe rejected execution from its
384 MiB cgroup; the compiler uses a 1,536 MiB limit, no swap and one CPU.
The historical inspector fixture contained 218 packages and 78 modules,
and all seven independent tx4 radio replay cases passed before launch.

The new build reproduced the 26-member RV32 core (`1cf89834`), finished
the offline download stage, and was observed executing `make world` inside
that service. It did not inherit host or target objects. Output is private
to `.local/npu-build-scratch/native-c2/dec03-e5a5-tx4-world/world-a`.
Do not restart it or flash an intermediate file. Check the current unit
state and terminal receipt, not the PID recorded at the time of observation.

## What counts as success

The launcher first checks the selected checked firmware, the mounted
archive roster, the real LZ4 download rule, and the compiler limits.
It must reject a probe impersonating a compiler. The historical FIT
validates the package/module inspector but is never credited to tx4.
Only `dispatch/world.json` after the actual world, full FIT/APK/module
readback and linked-radio replay qualifies the new image. Neither a
successful package build nor a running service qualifies the board.

## Terminal outcome

The [terminal readback](TERMINAL.json) supersedes the start notice. Attempt
A wrote `dispatch/failure.json` at 06:09 UTC on December 3: the backing
reserve check stopped the world during host ccache compilation. Its core
and download receipts have the same lock and invocation as the launch.
There is no `dispatch/world.json` or qualified tx4 FIT. The failure is not
evidence of a compiler error or an unbootable image. Preserve this attempt;
measure both backing volumes before admitting a new one.

The separate predecessor raw replay stopped at the same guard at 06:10 UTC.
Profiles 0 and 1 each have an independent verifier receipt; profile 2 does
not. The directed tx4 RRO activation attempt B failed a Windows volume
query before admission and produced no activation evidence. None of these
outcomes establishes physical retirement. Nothing was flashed.
