# Native RX worker qualification

The selected TX7 firmware pair and Linux 6.18.64 mt76 r7 remain unchanged.
The [experimental ingress checkpoint](../2026-12-04-rx-staging-ingress/REPORT.md)
adds a reconstructed queue dispatcher to the earlier C ring scheduler. The
actual checked C loader published both the selected and matched experimental
pairs. Nothing here selects a different production pair or contacts a device.

## Twelve completed assignments

[WORKERS.json](WORKERS.json) pins every delivered file in [workers/](workers/),
including the final corrections. These were twelve isolated tool-using
conversations on the direct OpenAI Responses API, all `gpt-6.2-sol` at `max`.
The first pass submitted four assignments, seven responses ended incomplete
at their exact 26,000-token cap, and the TXFREE client's read timed out without
a confirmed final response. Each assignment resumed separately. The descriptor
worker also corrected the reference assembly and reran its tests after a
compiler rejection. A submission and a passing local test are separate events:
[WORKER_TESTS.json](WORKER_TESTS.json) records the final checkout executions.

| Assignment | Delivered result and qualification boundary |
| --- | --- |
| 01 Common owner | Checks incremental and full owner evidence. The fresh 339-reply capture passed the existing POINT/RESULT receipt mode; the optional separately sealed journal was not used. |
| 02 Register binding | Decodes setup requests and checks ordered, retired RV32 accesses. The same numeric radio addresses were observed across two distinct execution contexts; not a continuous interrupt event. |
| 03 Indication reader | Freestanding C and generation/credit/ACK tests. Compared its front-end writes and block geometry with the actual selected decoder. |
| 04 Radio aggregation | C implementation and tests for up to seven fragments. Compared enqueue arguments, metadata writes, descriptor IDs, cache hints, links and block returns with native RV32. |
| 05 Staging consumer | C gather/retry/consume state machine with busy, delayed, wrap and drop controls. Host-compiled callback tests; not a linked replacement for the selected staging worker. |
| 06 Primary consumer | RV32 C sidecar against the selected primary worker and real helpers. Covers RX0 retain/retry vs RX1 drop, held ACTIVE, wrap and a stock-tail control. |
| 07 Descriptor writer | RV32 C sidecar, corrected listing replay and seven tests. Original selected writer/island bytes independently checked and executed; defined fields and reserved bits reported separately. |
| 08 GDMA retirement | Offline verifier and 18 provenance tests distinguish ACTIVE/DONE from generation-matched completion. No physical retirement established. |
| 09 FIFO provisioning | Freestanding initializer, access-width checks and controlled lease tests. A test-supplied statistics lease is not a live allocation grant. |
| 10 TXFREE attribution | Verifier, fixtures and 16 tests distinguish setup, source-ID returns and a real generation-bound TXFREE. The Linux TX owner remains pending. |
| 11 Multi-fragment Linux RX | Native selected/experimental comparison, all prefixes, all missing-buffer positions, independent ring wraps and real kernel nonlinear-byte readback. |
| 12 Loader export | Rebuild/export/verify of the matched experimental raw pair. Real replay also refused repackaged runtime DATA; neither installable nor flashable. |

Provider receipts and intermediate versions stay in the ignored local workspace.
The index includes their hashes, attempt status and confirmed call counts; no API
key, response body, raw firmware, router backup or calibration material is part
of this source checkpoint.

[SELECTED_MATRIX.json](SELECTED_MATRIX.json) records a fresh default TX7
rebuild in a 384 MiB, no-swap service. All 23 ELFs, the raw images and
the full manifest matched the selected build; all 25 linked-image groups
passed with no skips. The older `selected-a` comparison failed its
manifest-input check: CODE and DATA were equal, but `tools/npu_image.py`
had a different digest. It is not the positive repeat-build comparator.
The repository regression suite passed 541 tests, including the seven
portable checks on this checkpoint. These counts are separate from the
worker executables and native packet cases.

## Packet evidence

[MANY.json](MANY.json) covers 20 independent geometries/markers per pair, two
through seven fragments. The seven-fragment cases separate indication, staging
and host-ring wrap, as well as no wrap and simultaneous wrap. The original
decoder traverses the link even at exactly five descriptors; it returns the
second block only when it contains additional records. The actual selected
radio driver receives independently posted, nonadjacent pages. The kernel's
`skb_add_rx_frag_netmem`, `skb_pull`, `skb_copy_bits` and copy routines execute.
Every complete packet produced the expected 1,768 Ethernet bytes. The endpoint
is entry to `ieee80211_rx_list`, not mac80211 acceptance or client delivery.

Each pair also ran 330 partial-owner, short-queue or missing-posted-buffer
cases; they stopped at refill without transferring an entry. Twenty stale
generation cases per pair checked indication vs address retirement separately.
The two complete result sets matched before summarization. The source pair
was identified by its full CODE hash, and its new enqueue entry was checked
for every published fragment.

[BINDINGS.json](BINDINGS.json) joins setup evidence with, separately, two
returned native decoder projections. Selected setup records 312/314 install
the radio register base `0x2000a040` and ACK pointer `0x2000a050`.
A subsequent instruction confirmed each modeled register store retired.
Neither the ACK nor the consumer-index port `0x2000a048` is the host RX
interrupt latch. The independently run [OWNER.json](../2026-12-04-rx-staging-ingress/OWNER.json)
matched all 339 wire records with the selected common owner. All eight harts
remained parked, admission zero, and all thirteen drain counters zero.

[FRONT.json](FRONT.json) compares the two independent source projections
against twelve returned calls to the selected decoder. They overlap in
block retirement and link traversal: **do not compose them as-is** or a
full block can be credited twice. [WRITER.json](WRITER.json) binds the
272-byte writer and 16-byte ordering island to actual loader-copied CODE.
Both assembled fixture spans matched those bytes exactly. In the C comparison
all 21 completed cases matched defined fields, seven matched all 24 slot
bytes, and three stalled pairs remained pending. The reconstruction zeros
reserved bits that the original takes from scratch. The isolated writer's
GDMA/caller are modeled; the larger packet trials exercise the native guard.

## Reproduction

With the retained local inputs, from the repository root:

```sh
export PYTHONPATH=tools:tests:tests/npu:.local/npu-reset/python-lib
D=research/checkpoints/2026-12-04-npu-api-workers
python3 -B "$D/worker_tests.py"
python3 -B "$D/many_qualify.py"
python3 -B "$D/radio_binding.py"
python3 -B "$D/front_compare.py"
python3 -B "$D/writer_qualify.py"
python3 -B -m unittest discover -s tests -p 'test_npu_rx_worker_evidence.py'
systemd-run --user --wait --pipe --collect -p MemoryMax=384M -p MemorySwapMax=0 \
  -p CPUQuota=100% -p Nice=19 --working-directory="$PWD" python3 -B "$D/selected_matrix.py"
```

To validate the complete private capture, add `--capture PATH` to
`radio_binding.py`, pointing at the directory emitted by `capture_owner.py`.
The latter refuses to emit an owner result without a successful process exit.
Earlier attempts that omitted the verified extended observer budget stopped
before a command 338 reply and are not used as complete evidence.

Continue at ownership of the block-credit callback before linking the C reader
and aggregator, and at the missing peripheral producer-to-interrupt edge.
Keep device-origin READY, per-generation cross-master retirement, actual
TXFREE, complete FIT and real-client evidence open. No release or hardware
action is authorized by these tests.
