# TX4 ownership across V2 STOP

The [independent readback](OWNERSHIP.json) joins the Linux-published tx4
startup to the firmware TXFREE worker and the Linux token owner in one
offline replay. The selected lock remains `b29287ee`; no firmware bytes,
build selection or running compiler inputs were changed.

| State when STOP arrived | Firmware and Linux result for token 8194 |
| --- | --- |
| Hart 4 had a packet but no room in the private FIFO | The valid pending record still named packet 5, length 24. Making the unrelated FIFO slot available did not publish or free it. Linux kept its 4,096-byte mapping; watchdog work and a refused reset did not release it. |
| Hart 3 held the private FIFO head but Linux RX0 was full | The FIFO retained the original packet and both lengths. Freeing the unrelated host slot while closed did not start a copy. Linux kept the mapping and reset returned `-EOPNOTSUPP`. |
| Hart 3 had already submitted the channel-3 GDMA copy | The first device-status read said not done. Linux saw the actual pending descriptor and page and did zero work both before STOP and while seven harts were parked. After modeled device completion, the same hart resumed at the same instruction, published the 24-byte TXFREE once and returned the packet once. Linux synchronized the posted page and unmapped the original **4,096 bytes once**. |
| Same warm start and backpressure, no STOP | The private and host retries eventually delivered; the duplicate notification did not unmap the TX buffer twice. |

In the STOP cases the lagging worker was hart 4 (partial mask `0xef`)
or hart 3 (`0xf7`). The bound control client then saw all eight parked
(`0xff`) but **zero current-epoch drain reports**. Reclaim, prepare,
release, rearm and reopen were denied. The five reports from the initial
empty epoch stayed in epoch one; none qualified epoch two. Permission to
release a particular completed mapping is not permission to tear down all
queues.

## How this was tested

- Real selected CODE and Linux-published DATA entered raw reset. The
  loader-supplied plan and session identity were preserved, six bootstrap
  callbacks ran, and all eight harts parked. Only this empty initial epoch
  was given five **modeled** platform reports to establish a running fixture.
- The selected ARM64 MT7996 initializer emitted the two command-19 register
  addresses and command-33 token partition for both HIF layouts. The primary
  layout was used to model warm WFDMA registers: their values were not read
  from a board. Hart 2 performed both real index reads before acknowledging
  refresh. All eight actual refresh acknowledgements and the authenticated
  BIND were required before injecting a normal device-shaped TX completion.
  The geometry and queue setup are not a complete strict cold attachment.
- Each case starts from a copy-on-write fork of that same empty bound guest.
  No ownership, epoch, nonce or drain state is imported after a TX packet
  exists. In the in-flight case the host sampled the current descriptor and
  page, not just the final returned buffer. Execution paused in
  `npu_gdma_copy` at `0x840444da`, with no semaphore held. Only the original
  owner was allowed to finish before its next installed outer gate.
- The actual Linux NAPI, IDR and TXWI return code is from the verified native
  radio/Kbuild pair used in the preceding TXFREE matrix, not the unfinished
  tx4 world. The V2 host client is executed ARM64 code, checked against its
  native reference. The harness schedules STOP; the checked DMA-reset path
  still refuses release. This does not show production reset issuing V2 STOP
  or RRO CLOSE.
- [Readback](readback.py) independently decoded the installed jumps and
  matched the three complete gate bodies against the raw tx4 CODE with
  RISC-V binutils. REA's connected ELF frontend does not support RV32.
  Nine receipt controls rejected premature parking, stale drain credit,
  lost ownership, wrong page/descriptor and double release. Both complete
  standalone [tx3 and tx4 matrices](REGRESSION.json) reproduced their
  prior results, seven cases each. The full host suite passed 304 tests in
  a network-disabled namespace with disposable writable `.local` and
  `.build` fixture roots; its source was read-only. The final test log
  SHA-256 is `c539df948ae4ca55a98929d99e007070f69db5c95b779879683328af029b424e`.

## Reproduce

From the canonical WSL checkout, run `run.py <fresh-name>` in this
checkpoint with Python 3. The launcher uses the selected local published
loader fixtures, a private output directory, no network, one low-priority
CPU, 192 MiB and no swap. It accounts for both existing producers without
starting a second full firmware replay. After the unit finishes, run
`readback.py <absolute-run-directory>` with Python. The recorded run is
`.local/npu-build-scratch/native-c2/dec03-tx4-stop-ownership/combined-c`.

A 384 MiB admission denial was not a firmware failure. Earlier directed
runs exposed an unmasked test call and missing warm WFDMA register backing;
neither is counted. Scratch RAM was also moved away from the Linux-published
mailbox at `0x43000000`; the actual mailbox, registers and posted DMA page
were not relocated.

**Next:** exercise the linked `mt76_npu_rro_close` caller through
`airoha_npu_wlan_rro_close` and firmware RRO CLOSE with a live owner
from the full tx4 cold setup. The checked `mt7996_dma_reset` path and
the V2 STOP replay above are different calls. Physical engine-specific
drain witnesses, recovery/rearm and real clients are still required.
Channel-3 timing, the radio event, hardware cache operations and Linux
framework services are modeled. There was no board operation.
