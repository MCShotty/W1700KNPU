# tx4 upstream sync and full-image build

## Source and project history

The [upstream comparison](../../../docs/NONOC_MERGE.md) was repeated against
the prepared tx4 source, not a predecessor. It separates official source,
the shipped W1700K snapshot, the board-specific carrier and the two GitHub
PRs. All upstream pins were already current. Only the project goes on top;
do not merge an unrelated OpenWrt repository into this integration repository.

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

## What counts as success

The launcher first checks the selected checked firmware, the mounted
archive roster, the real LZ4 download rule, and the compiler limits.
It must reject a probe impersonating a compiler. The historical FIT
validates the package/module inspector but is never credited to tx4.
Only `dispatch/world.json` after the actual world, full FIT/APK/module
readback and linked-radio replay qualifies the new image. Neither a
successful package build nor a running service qualifies the board.
