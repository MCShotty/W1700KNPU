# December 3 storage cleanup

The guest cleanup was performed while the NPU goal was paused. The host compaction was completed after the user continued. No firmware build, flash, or source change was needed for the storage operation.

| Reclaimed inside Ubuntu | Verified basis | Allocated bytes |
| --- | --- | ---: |
| 11,728 unpacked third-party firmware cache members | 2,932 files in each of four completed historical builds; each matched both the release archive and the independent unpacked keeper | 6,188,154,880 |
| 1,587 loose Git objects | Already packed; verified every pack, identical complete object and ref inventories, full Git fsck passed | 86,638,592 |
| Seven cached APT downloads and two generated APT indexes | Downloads matched the configured package repository's SHA-256 and size; three unverified downloads and all installed packages were retained | 155,738,112 |
| **Total** | No double counting | **6,430,531,584 (5.99 GiB)** |

Windows D: had **12,977,119,232 bytes free (12.09 GiB)** both before cleanup and after the first guest sync and trim. Its **8,083,861,504 trimmed bytes** were not counted as Windows free space.

After a fresh idle audit, Ubuntu was the only running distro, with two idle REA connections and no build locks. The Windows helper obtained an exclusive offline handle to the registered Ubuntu VHDX and `CompactVirtualDisk` returned zero. The recovery and scratch disks were not compacted.

| Measurement | Ubuntu VHDX bytes | D: free bytes |
| --- | ---: | ---: |
| Before compaction | 180,774,502,400 | 12,977,119,232 |
| Offline, after compaction | 174,894,088,192 | 18,857,533,440 |
| Immediately after restart | 174,927,642,624 | 18,823,979,008 |
| After the working mount remained available in a separate shell | 174,941,274,112 | 18,810,347,520 |

The settled gain was **5.43 GiB on D:**, to **17.52 GiB free**. The transient mount initially disappeared when WSL idled; the established temporary Ubuntu session keepalive restored it without changing persistent settings. Both scratch mount paths, two marker hashes, the original worktree and refs, and the four historical FIT hashes were rechecked. The local Windows receipt is `result-20261203T1342559856Z.json` under `W1700K-BuildScratch\maintenance\20261203-disk-cleanup`, SHA-256 `481da46882f9b55bd9bf44880ee3bcef8e6c89f19852b8aec1f872cc3a0097b0`.

## Restore

Only unselected regular public vendor payloads (not Airoha, MediaTek, board firmware, source code or modified files) were retired in `world-build-q4`, `world-build-q5`, `world-inode-q1` and `world-bytewise-q1` under `.local/npu-isolated-world`. No directories or symlinks were removed. The original unpacked lower build is unchanged. The four historical upper caches are no longer complete independent extractions: restore before trying an exact replay of one of those old trees. Existing FITs, installed firmware, run logs, and terminal receipts were not cleanup targets.

The local helper and exact restoration map are in `.local/maintenance-disk-20261203/` in the canonical WSL checkout. Twelve sample files were restored independently from the unpacked keeper and twelve from the archive. All remaining keeper hashes and the four image hashes were checked after removal.

```sh
# From /home/captain/W1700KNPU, only when an old build's complete cache is needed:
python3 -B .local/maintenance-disk-20261203/vendor_cache.py restore-archive \
  92517e543aace2585c55edbb897366598b08f70148173bab20c61e908c060b50
```

The archive-only restore uses the retained `.build/openwrt/dl/linux-firmware-20260910.tar.xz`, verifies its recipe hash `f3937ca282ba256242e2b6dbe523df8a80007d29ffd61f56d270190865492ea8`, and does not overwrite differing contents. The `restore` mode uses the separate unpacked keeper. A full restore consumes roughly the space reclaimed from this cache.

Local deletion journal SHA-256: `493d5fc8423b102f32f1467d3e043bb9e9d63c5fe1e827fab2893a86df127649`. Unpublished code, source lock `68910d19`, Git refs, and pre-existing untracked files matched their pre-cleanup checksums. No personal photos, database files, deployment archives, recovery data, or other users' Recycle Bin entries were changed.
