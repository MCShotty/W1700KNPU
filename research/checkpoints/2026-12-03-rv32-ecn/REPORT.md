# What UBI2 v08 adds to the W1700K NPU

The shipped non-OC RV32 firmware adds a real congestion-marking queue worker, not
just a new version string. The corresponding HWNAT control in official v03 is a
stub. The v08 worker is **not a drop-in replacement** for the project's checked
packet path. [Pinned inputs, counts and resulting byte hashes](EVIDENCE.json).

## What actually executed

| Path | Observed result |
| --- | --- |
| HWNAT control | Executed both public binaries' actual group dispatcher and SRAM function-table entry. For all 21 cases per image, v03 returned handled (`1`), logged unsupported and left SRAM unchanged. The v08 entry accepted disable, enable, debug and queue selection. Disable cleared enable and debug; debug enabled the worker even when turning logging off. Enable and queue-selection behaved independently. Every case compared all 64 KiB of modeled SRAM. |
| Queue decision | The v08 DATA image initializes queue ID 7 and threshold 100. The RV32 branch called its mark routine only for a modeled depth **strictly greater** than the threshold (100 did not mark; 101 did). This is a depth comparison, not evidence of a complete L4S AQM or lower latency. |
| Complete queue invocation | Executed the actual worker through return for 288 single-descriptor cases, across two ring indices and two modeled port selector paths. Verified each depth query, the full frame, guard bytes, and the addresses, sizes **and values** of all 864 descriptor handoff writes. It marked 96 frames, including 24 Not-ECT frames. Of the IPv4 cases, 36 handed back a changed header with its old checksum. Another 96 disabled controls stopped at the idle timer before touching the descriptor or packet. |
| Mark routine | 3,072 ordinary IPv4/IPv6 frames covered every DSCP/ECN combination, untagged, 802.1Q and stacked 802.1ad/802.1Q, with and without PPPoE. The routine set CE even on all 768 Not-ECT inputs; 1,152 of 1,536 IPv4 headers no longer verified at the routine's return. It preserved other frame bytes. Two non-IP controls were unchanged. |
| Current Linux reference | Compiled the selected Linux 6.18.64 `IP_ECN_set_ce` and `IP6_ECN_set_ce` function bodies with their actual checksum helpers. In 6,144 calls they left all 1,536 Not-ECT cases unchanged; every one of the 3,072 IPv4 headers validated. The IPv6 `CHECKSUM_COMPLETE` adjustment was checked separately against an independent arithmetic oracle. Three deliberately incorrect host reference variants were rejected. |

These are RV32 machine-code results with modeled registers, buffers and logger,
and separate native-host executions of the Linux helpers. No frames were sent.
The execution does not observe a physical DMA handoff, MAC checksum repair,
actual queue depth, physical scheduling, or a live IP checksum on the wire.

## Port decision

Retain the checked pair. A handled flag from the old callback does **not**
advertise L4S support. Do not lift the v08 marker unchanged: marking Not-ECT
as CE loses the sender's capability distinction, and a checksum repair after
the modeled handoff cannot be presumed. Linux already has suitable ECN header
helpers for traffic it owns. A future RV32 path still needs a justified queue
policy, verified header/descriptor ownership and either a correct checksum
update or a proven hardware offload contract. A single global queue threshold
alone does not establish [RFC 9331 L4S](https://www.rfc-editor.org/rfc/rfc9331.html);
see the [RFC 3168 router marking rules](https://www.rfc-editor.org/rfc/rfc3168.html#section-5).

## Reproduction

Use the two pairs identified by the [FIT readbacks](../2026-12-03-upstream-mdio/REPORT.md)
and the prepared kernel source. Only the generated reports belong in Git.

```sh
python3 -B carrier_ecn.py "$OFFICIAL_PAIR_DIR" "$CARRIER_PAIR_DIR"
python3 -B ring_ecn.py "$CARRIER_PAIR_DIR"
python3 -B linux_reference.py "$PREPARED_LINUX_6_18_64"
```

The first two programs use Unicorn RV32, with Capstone decoding the compressed
caller jump as RV32C; the third uses the host C compiler and no kernel module.
Duplicate runs produced the same three receipts.

## The v08 boot announcement

The same two images differ in an unrelated startup detail. The
[core-zero comparison](boot_notice.py) executed both eight-entry hart
dispatch tables, supplying only the modeled hart-ID CSR. It then ran the
actual core-zero bodies with the initialization helpers and diagnostic
logger modeled. [Nine core-zero cases and the selected entries](BOOT-NOTICE.json).
The v03 body did not access the status register. v08 printed a literal zero,
wrote `0x4321` to the modeled register, read it back for a diagnostic, and
proceeded to another initialization call. Returning zero on readback did
not prevent that call or the normal return. No full boot was run here:
the flag is an early core-zero milestone, not a verification that all eight
harts are ready, that the firmware accepts work, or that DMA has stopped.
