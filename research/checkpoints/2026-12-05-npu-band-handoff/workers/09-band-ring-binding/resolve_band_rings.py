"""Check curated band-ring receipts without running firmware or accessing a device."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

from band_native import EvidenceError, need, resolve_native

COLD = Path("research/checkpoints/2026-12-04-npu-cold-admission")
FILES = {
    "s5": COLD / "HOST_WINDOW.json",
    "s6": COLD / "RETAIL_RINGS.json",
    "s7": COLD / "GEOMETRY.json",
    "s9": Path("research/checkpoints/2026-12-05-npu-buffer-ownership/STOP_BUS.json"),
}
# s7:3-6 records the input receipt identities, not raw CODE hashes.
RECEIPT_SHA = {
    "s5": "7febe75d89030fe5f0aeb9755830058e478a58609becec07c12a156fb500a15e",
    "s6": "14f3dc7f68b3a836502e76fad51f6241910b087840e232588dcd3e2b3d523c4c",
}
HOST_CODE = "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b"
REGMAP_BASE, SOC = 0x0030d000, 0x1e900000  # s8:11,26-34
RV_WINDOW = SOC + REGMAP_BASE
SAMPLE_OFFSETS = (0xa0, 0xb0, 0x180, 0x190, 0xa4, 0xb4)  # s7:364-377


def verify_bytes(source, blob):
    need(hashlib.sha256(blob).hexdigest() == RECEIPT_SHA[source],
         f"{source}: receipt SHA-256 mismatch")


def unique_object(pairs):
    result = dict(pairs)
    need(len(result) == len(pairs), "duplicate JSON key in receipt")
    return result


def load_project(root):
    receipts = {}
    for source, rel in FILES.items():
        blob = (Path(root) / rel).read_bytes()
        if source in RECEIPT_SHA:
            verify_bytes(source, blob)
        receipts[source] = json.loads(blob, object_pairs_hook=unique_object)
    return receipts


def exact(got, expected):
    if type(got) is not type(expected):
        return False  # In particular, JSON true is not a count of 1.
    if isinstance(expected, dict):
        return got.keys() == expected.keys() and all(exact(got[k], v) for k, v in expected.items())
    if isinstance(expected, list):
        return len(got) == len(expected) and all(exact(x, y) for x, y in zip(got, expected))
    return got == expected


def expect(got, expected, label):
    need(exact(got, expected), f"{label}: unexpected value or shape")


# Event order, not logical-band order. s5:5-182,184-225.
# (block offset, DMA word, count, host stride, wire serial, stage)
HOST_LAYOUT = (
    (0xa0, 0x83040000, 1024, 208, 12, None),
    (0x180, 0x83038000, 512, 24, 23, None),
    (0x190, 0x8303c000, 512, 24, 23, None),
    (0xb0, 0x83a80000, 512, 208, 301, "hardware-start-test"),
)
HOST_CALLERS = {
    "reset8": ("mt76_dma_queue_reset+0x114", 285216296),
    "reset12": ("mt76_dma_queue_reset+0xf0", 285216260),
    "count": ("mt76_dma_sync_idx+0xac", 285215904),
    "base": ("mt76_dma_sync_idx+0x80", 285215860),
    "read12": ("mt76_dma_read_dma_idx+0x70", 285214936),
}
HOST_OWNER = {  # s5:3,229,762; s8:21-25,51-67
    "constructor": "5f7703a3fd9280ede210f3676b11560e05ff4c8dc7f69b52d9c31c65f5421f6b",
    "wire301": "113006dda7d747966e4903dbb1032245c9c9650e7ef62c7220f162da9ca07545",
    "queues": "f4b8fc9961aeed13f7cb36547a1290e5cddd820a58423b2b6cd5984d9ef3688a",
}


def check_host(h):
    expect(h["schema"], "selected-host-adapter-programming/v1", "s5 schema")
    expect(h["code"], HOST_CODE, "s5 selected CODE")
    expect({k: h[k] for k in HOST_OWNER}, HOST_OWNER, "s5 owner")
    for key in ("physical", "hardware_started", "observer_mmio_reads", "observer_mmio_writes"):
        expect(h[key], False, f"s5 {key}")
    events, rows = h["events"], h["host_rows"]
    expect(len(events), 16, "s5 event count")
    need(len(rows) == 4 and len({r["q"] for r in rows}) == 4, "s5 queue objects not distinct")
    ordinal = 0
    blocks = []
    for offset, dma, count, stride, wire, stage in HOST_LAYOUT:
        rx = offset in (0x180, 0x190)
        sequence = [(8, 0, "reset8")]
        if rx:
            sequence.append((12, 0, "reset12"))
        sequence += [(4, count, "count"), (0, dma, "base")]
        if rx:
            sequence.append((12, 0, "read12"))
        base_event = None
        for rel, value, role in sequence:
            caller, arm_return = HOST_CALLERS[role]
            event = events[ordinal]
            expect(event, dict(after_wire=wire, arm_return=arm_return, caller=caller,
                               offset=offset + rel, op="read" if role == "read12" else "write",
                               stage=stage, to_device=True, value=value, width=4),
                   f"s5 event {ordinal} forwarding/operation at {offset + rel:#x}")
            if role == "base":
                base_event = dict(event, ordinal=ordinal)
            ordinal += 1
        # The DMA words are comparable only inside the validated s5/s8 owner.
        # The name and count do not choose the row.
        candidates = [r for r in rows if exact(r["dma"], base_event["value"])]
        need(len(candidates) == 1, f"s5 block {offset:#x} has no unique same-owner DMA row")
        row, = candidates
        expect([row["n"], row["stride"], row["rc"]], [count, stride, 0], f"s5 queue at {offset:#x}")
        blocks.append(dict(offset=offset, publication=base_event, row=row,
                           arm_regmap_address=REGMAP_BASE + offset, modeled_rv_address=RV_WINDOW + offset,
                           dma_base=base_event["value"], count=row["n"], stride=row["stride"],
                           plus8_reset=0, plus12_reset=0 if rx else None, plus12_read=0 if rx else None))
    expect(ordinal, len(events), "s5 covered events")
    phases = ("band1.before", "band1.after", "band2.before", "band2.after", "hardware.before")
    expect(sorted(h["snapshots"]), sorted(phases), "s5 snapshot boundaries")
    for i, phase in enumerate(phases):
        snap = h["snapshots"][phase]
        end, queue_count = (13, 20) if i == 0 else (16, 21)
        expect([snap[k] for k in ("events", "wire", "normal_queue_count", "host_stage")],
               [end, 301, queue_count, None], f"s5 {phase} chronology")
        values = {hex(e["offset"]): e["value"] for e in events[:end] if e["op"] == "write"}
        expect(snap["offsets"], values, f"s5 {phase} modeled writes")
        gate = snap["gate"]
        expect(gate["worker"], dict(feature=0, mode=0, service=0, start=0), f"s5 {phase} worker")
        expect([gate["admission"][k] for k in ("closed", "active")] +
               [gate["barrier"][k] for k in ("armed", "released")], [1, 0, 0, 0], f"s5 {phase} gate")
    return dict(sources=["s5", "s8"], evidence_class="direct receipt values in a modeled owner",
                code=h["code"], owner={k: h[k] for k in HOST_OWNER}, physical=False,
                hardware_started=False, blocks=sorted(blocks, key=lambda b: b["offset"]))


def check_retail(r):
    expect([r["physical"], r["full_module_init"]], [False, False], "s6 execution scope")
    expect(r["scope"], "two native normal post-allocation blocks; synthetic DMA and mapped MMIO", "s6 scope")
    expect([r["accessor"]["entry"], r["accessor"]["bytes"]], [269290848, 36], "s6 accessor")
    result = {}
    for kind, block, count, stride, dma, entry in (
        ("tx", 0xa0, 1024, 208, 0x83080000, 301999036),
        ("rx", 0x180, 512, 24, 0x83040000, 301998204),
    ):
        s = r["slices"][kind]
        expect([s[k] for k in ("count", "stride", "supplied_dma", "entry", "stop", "bytes")],
               [count, stride, dma, entry, entry + 100, 100], f"s6 {kind} native-slice metadata")
        bases = [dma, dma + count * stride]
        trace = []
        for rel, pair in ((4, (count, count)), (12, (0, 0)), (8, (0, 0)), (0, bases)):
            for side, value in enumerate(pair):
                i = len(trace)
                trace.append(dict(offset=block + side * 0x10 + rel, width=4, value=value,
                                  caller=entry + (8 + 12 * i if i < 7 else 96), kernel_pc=269290872))
        expect(s["trace"], trace, f"s6 {kind} MMIO trace/dimensions")
        result[kind] = dict(count_each=s["count"], stride=s["stride"], dma_bases=bases,
                            offsets=[block, block + 0x10])
    return dict(source="s6", evidence_class="native ARM slice observations with synthetic DMA/MMIO",
                physical=False, full_module_init=False, **result)


def replay_trials(r7, retail):
    """Expected receipt tuples (input words, outcome, valid), not a geometry gate."""
    tx, rx = retail["tx"], retail["rx"]
    raw_retail = tx["dma_bases"] + rx["dma_bases"] + [tx["count_each"]] * 2
    # All the single-base controls use the count-corrected retail vector.
    count_corrected = raw_retail[:5] + [r7[5]]

    def change_base(i, word):
        vector = count_corrected[:]
        vector[i] = word
        return vector

    return {
        "observed-r7-host-writes": (r7, "ok", 1),
        "observed-retail-slices": (raw_retail, "tx-count", 0),
        "retail-only-tx1-count-changed": (count_corrected, "ok", 1),
        "last-rx-fits": (change_base(3, 0x83ffd000), "ok", 1),
        "last-rx-overflows": (change_base(3, 0x83ffe000), "pool-end", 0),
        "out-of-pool": (change_base(3, 0x84000000), "pool-end", 0),
        "missing-base": (change_base(0, 0), "pool-low", 0),
        "mailbox-overlap": (change_base(0, 0x83000000), "mailbox", 0),
        "rings-overlap": (change_base(1, raw_retail[0]), "overlap", 0),
        "unaligned-tx1": (change_base(1, raw_retail[1] + 4), "ring-align", 0),
    }


def check_w22(g, host, retail):
    expect(g["host_window"], RECEIPT_SHA["s5"], "s7 host-receipt reference")
    expect(g["retail"], RECEIPT_SHA["s6"], "s7 retail-receipt reference")
    expect(g["cold_pair"], "4d9762441e594aa7d3c132d756f918c76ff25eddc0db38567c95eb5e92105bda", "s7 cold pair")
    expect([g["physical"], g["active_gate_executed"]], [False, False], "s7 execution scope")
    blocks = {b["offset"]: b for b in host["blocks"]}
    r7 = [blocks[k]["dma_base"] for k in SAMPLE_OFFSETS[:4]] + [blocks[k - 4]["count"] for k in SAMPLE_OFFSETS[4:]]
    trials = replay_trials(r7, retail)
    expect(sorted(g["trials"]), sorted(trials), "s7 trial names")
    observations = {}
    for name, (words, reason, valid) in trials.items():
        t = g["trials"][name]
        prefix = f"s7 {name}"
        expect(t["words"], words, f"{prefix} replay words")
        expect(t["register_reads"], list(SAMPLE_OFFSETS) * 2, f"{prefix} sampled addresses/order")
        expect(t["sample_stores"], [[dst + 4 * i, v] for dst in (0, 32) for i, v in enumerate(words)],
               f"{prefix} sample stores")
        expect([t["mailbox"], t["fences"], t["same"], t["changed_same"]],
               [[0x83000000, 256], [2214884010, 2214884010], 1, 0], f"{prefix} sampling controls")
        expect([t["geometry"], t["native_valid"]], [reason, valid], f"{prefix} validity")
        observations[name] = dict(words=t["words"], native_valid=t["native_valid"], geometry=t["geometry"])
    return dict(source="s7", evidence_class="modeled replay of selected register inputs, not a running gate",
                sampled_offsets=list(SAMPLE_OFFSETS), samples_per_trial=2, active_gate_executed=False,
                physical=False, trials=observations)


def check_stop(s, host_code):
    expect([s["physical"], s["observer_guest_writes"], s["matched"], s["stopped_before"]],
           [False, False, 10, 11], "s9 callback scope")
    expect(s["scope"], "All emulated data accesses in each complete selected wire callback, not independent bus masters or a running device generation.", "s9 scope")
    expect(s["selected"], host_code, "s9 selected CODE (not an owner join)")
    expect(s["full_owner"], "ce7fe3dc3996ffb359b8cd4628f77d58efb755238f225b347f05c879d8fb3740", "s9 owner reference")
    pub = [0x1fb50908, 0x1fb5090c, 0x1fb50918, 0x1fb5091c]
    monitors = s["monitors"]
    expect(monitors, dict(
        host_ring_configuration=sorted(RV_WINDOW + k for k in SAMPLE_OFFSETS),
        rx_ring_publication=pub,
        gdma=[531824640, 531824644, 531824648, 531824656, 531824660, 531824664,
              531824688, 531824692, 531824696, 531825156],
        ppe_observed=[531628132, 531956992, 531959296, 531959300, 531959324, 531959368,
                      531959604, 531960064, 531961088, 531963392, 531963396, 531963464, 531965184]),
        "s9 monitor addresses (an address-set comparison, not an owner join)")
    touched = {a for group in monitors.values() for a in group}
    writes = [dict(address=a, value=v, pc=pc, instruction=i, width=4, hart=0) for a, v, pc, i in (
        (0x1ec0c000, 1, 2214872818, 49288), (0x1ec0c03c, 7, 2214873022, 56520),
        (0x0c200004, 9, 2214605020, 50112),
    )]
    external = [dict(address=a, count=1, operation=op, width=4) for op, a in (
        ("r", 0x1ec0c000), ("r", 0x1ec0c030), ("r", 0x1ec0c034), ("r", 0x1ec0c03c),
        ("w", 0x0c200004), ("w", 0x1ec0c000), ("w", 0x1ec0c03c),
    )]
    expect(sorted(s["callbacks"]), ["10", "8", "9"], "s9 selected callbacks")
    callbacks = {}
    for serial, insns, bus in (("8", 464, 144), ("9", 491, 151), ("10", 471, 151)):
        c = s["callbacks"][serial]
        expect([c["cpu_harts"], c["data_accesses"], c["observed_instructions"]],
               [{"0": insns}, bus, insns], f"s9 callback {serial} CPU scope")
        expect(c["engine_register_intersections"], dict.fromkeys(monitors, []), f"s9 callback {serial} intersections")
        expect(c["external_or_other"], external, f"s9 callback {serial} external accesses")
        expect(c["external_writes"], writes, f"s9 callback {serial} external stores")
        need(not any(a["address"] in touched for a in c["external_or_other"]), "s9 external access overlaps monitor")
        entries = c["named_entries"]
        expect([entries[k] for k in ("npu_barrier_stop", "npu_barrier_record_drain", "npu_admission_retire_irq")],
               [int(serial == "9"), 0, 0], f"s9 callback {serial} stop scope")
        callbacks[serial] = dict(hart=0, data_accesses=bus, external_writes=c["external_writes"],
                                 engine_register_intersections=c["engine_register_intersections"])
    return dict(source="s9", evidence_class="bounded emulated CPU-access observations", physical=False,
                stopped_before=s["stopped_before"], callbacks=callbacks,
                configuration_monitor=monitors["host_ring_configuration"],
                publication_monitor=pub, arithmetic_pair_starts=[pub[0] - 8, pub[2] - 8],
                native_band_for_publication_monitor=None, independent_engine_retirement=None)


def check_receipts(receipts):
    """Semantic checks; command-line callers first load and verify receipt bytes."""
    try:
        native = resolve_native()
        host = check_host(receipts["s5"])
        retail = check_retail(receipts["s6"])
        w22 = check_w22(receipts["s7"], host, retail)
        stop = check_stop(receipts["s9"], host["code"])
    except (KeyError, TypeError, IndexError, AttributeError) as exc:
        raise EvidenceError(f"malformed evidence: {exc}") from exc
    # No length/name/low-bits fallback exists for a native bind.
    return dict(native=native, host_r7=host, retail=retail, w22=w22, stop_bus=stop,
                reconciliation={
                    "host_to_modeled_rv": "same reset-born owner per s8; RV word = SOC + REG_BASE + offset",
                    "host_rows_to_publications": "unique DMA word within that owner; count checked after pairing",
                    "w22_to_host_and_retail": "byte-linked receipts and exact ordered address/value replay, not shared live state",
                    "stop_to_host": "address-set comparison and selected CODE identity only, not a live owner join",
                    "native_to_host_or_retail": {"status": "unbound", "shared_owner_and_address_space_witness": None},
                }, missing_hardware={
                    "native_runtime_pointer_and_cursor_values": None,
                    "native_to_host_mmio_or_dma_translation_and_owner": None,
                    "physical_ring_capacity_and_instance": None,
                    "physical_control_acceptance_and_peer_index_producer": None,
                    "independent_engine_completion_or_final_retirement": None,
                })


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=Path.cwd(), help="checkout containing s5/s6/s7/s9")
    args = parser.parse_args(argv)
    try:
        report = check_receipts(load_project(args.project_root))
    except (OSError, ValueError) as exc:
        print(f"evidence check failed: {exc}", file=sys.stderr)
        return 1
    report["verified_receipt_sha256"] = RECEIPT_SHA
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
