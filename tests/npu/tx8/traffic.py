"""Run the checked RV32 transmit and return paths with device-shaped fixtures.

The descriptors are test inputs, GDMA is modeled and the transmit/return
schedules are independent. No live packet, throughput or IRQ is claimed.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [
    str(ROOT / "research/checkpoints/2026-12-03-npu-txdone-return"),
    str(ROOT / "research/checkpoints/2026-12-03-npu-tx-submit"),
    str(ROOT / "tests/npu"),
    str(ROOT / "tools"),
]
from return_peer import ReturnPeer
import peer
import tx8_candidate
from peer import Peer
from npu_image import validate


def descriptor(lane, length):
    txp = bytearray(76)
    dma = 0x87201000
    token = 8192 + lane
    struct.pack_into("<H", txp, 34, token)
    todo, spans = length, []
    while todo:
        n = 2048 if todo > 4095 else todo
        struct.pack_into("<I", txp, 40 + len(spans) * 4, dma + length - todo)
        struct.pack_into("<H", txp, 64 + len(spans) * 2, n)
        spans.append(n)
        todo -= n
    txp[39] = len(spans)
    desc = (
        struct.pack("<IIII", 1 | (76 << 1) | (length << 18), dma, 0, 0)
        + txp
        + bytes(116)
    )
    row = dict(
        group=lane,
        dma_addr=dma,
        token=token,
        published_length=length,
        length=length,
        form="fw-txp",
        segments=spans,
    )
    return desc, row


def run(pair):
    revision = tx8_candidate.selected_revision(
        json.loads((ROOT / "firmware/source-lock.json").read_bytes())
    )
    pins = tx8_candidate.read_spec(ROOT, revision)["checked_npu_pair"]
    # A new process owns each revision's archived worker harness. Keep the
    # radio depths (512/1024) independent of the host-adapter allocation.
    peer.HOST_DEPTH = (1024, 1024 if revision == "r6" else 512)
    manifest = (pair / "manifest.json").read_bytes()
    validate(
        (pair / "CODE.bin").read_bytes(),
        (pair / "DATA.bin").read_bytes(),
        json.loads(manifest),
    )
    args = dict(
        pins=(pins["code"], pins["data"]), manifest_pin=sha256(manifest).hexdigest()
    )
    send = Peer(pair, **args)
    receive = ReturnPeer(pair, retry=True, **args)
    lengths = [64, 1500, 4095, 4096, 6143, 8191]
    for lane in (0, 1):
        for length in lengths:
            desc, row = descriptor(lane, length)
            assert not send.run(desc, row, busy=True)["advanced"]
            transfer = send.run(desc, row)
            assert (
                transfer["wire_txp_length"] == length
                and transfer["working_slot_released"]
            )
    returns = {}
    for mode in (
        "ready",
        "empty",
        "no-replacement",
        "host-busy",
        "private-busy",
        "both-busy",
        "stay-busy",
    ):
        _, result = receive.receive(
            [0, 8191, 8192, 24575], mode=mode, followup=mode == "both-busy"
        )
        if mode in ("empty", "no-replacement"):
            assert not result["consumed"]
        elif mode == "stay-busy":
            assert result["host_must_retain"] and result["private_owner_retained"]
        else:
            assert (
                result["host_ids_forwarded"] == [8192, 24575]
                and result["packet_returns"] == 1
            )
            assert result["firmware_ids_returned"] == [0, 8191]
        returns[mode] = {
            k: result[k]
            for k in (
                "packet_returns",
                "consumed",
                "private_retry_polls",
                "host_retry_polls",
                "host_must_retain",
            )
            if k in result
        }
    return dict(
        pair=pins,
        revision=revision,
        host_depth=peer.HOST_DEPTH,
        radio_depth=peer.WIRE_DEPTH,
        lanes=2,
        lengths=lengths,
        accepted=2 * len(lengths),
        backpressured=2 * len(lengths),
        txfree=returns,
        physical=False,
        limits="Separate injected descriptors and TXFREE notifications with modeled GDMA.",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pair", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    if not __debug__:
        parser.error("Run with assertions enabled")
    args = parser.parse_args()
    result = run(args.pair)
    with args.report.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
    print("TX descriptor and TXFREE cases passed")
