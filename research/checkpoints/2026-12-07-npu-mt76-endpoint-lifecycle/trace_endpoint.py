#!/usr/bin/env python3
"""W33: Trace unmodified compiled AArch64 mt76/mt7996e/airoha_npu endpoint lifecycle past public return on live W32 RV32 guest."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
import os
os.environ.setdefault("NPU_EMULATION_TIMEOUT_US", "120000000")
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
W32 = HERE.with_name("2026-12-07-npu-bootstrap-resources")
W31 = HERE.with_name("2026-12-05-npu-resource-wait")
W30 = HERE.with_name("2026-12-05-npu-bootstrap-scalars")
ATLAS = HERE.with_name("2026-12-07-npu-full-re-atlas")
DMA_DIR = HERE.with_name("2026-12-03-tx6-pci-dma")
PAIRED_DIR = HERE.with_name("2026-12-04-radio-start-compare")
UNWIND_DIR = HERE.with_name("2026-12-04-radio-ready-unwind")
STREAM_DIR = HERE.with_name("2026-12-04-wm-stream")
FWDL_DIR = HERE.with_name("2026-12-04-fwdl-retirement")
RX_RESP_DIR = HERE.with_name("2026-12-03-tx6p1-radio-response")
PCI_OWN_DIR = HERE.with_name("2026-12-03-tx6-pci-ownership")
COLD_PROBE_DIR = HERE.with_name("2026-12-03-cold-probe")

for p in (
    W32, W31, W30, PAIRED_DIR, UNWIND_DIR, STREAM_DIR, FWDL_DIR,
    RX_RESP_DIR, DMA_DIR, PCI_OWN_DIR, COLD_PROBE_DIR,
    ROOT / "tools", ROOT / "tests/npu", ROOT / ".local/npu-reset/python-lib",
):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import resource_pair as w32_pair
from resource_pair import BASE, need, sha, get, digest
import provider_run as old
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_PC

CELLS = {
    "txcheck": 0x3E90469C,
    "pkt": 0x3E90396C,
    "txpkt": 0x3E902AB8,
    "ba": 0x3E902CE4,
}


def load_function_index():
    doc = get(ATLAS / "FUNCTIONS.json")
    return [(f["entry"], f["end"], f["name"], f["subsystem"]) for f in doc["functions"]]


def locate_rv32_owner(pc: int, fn_index, w32_syms: dict) -> str:
    for name, info in w32_syms.items():
        if info["pc"] <= pc < info["pc"] + info["bytes"]:
            return f"w32:{name}"
    if 0x8405D000 <= pc < 0x8405D800:
        return "w31:resource-wait"
    if 0x84055B00 <= pc < 0x84055E00:
        return "w19:rx-consumer"
    if 0x84059000 <= pc < 0x84059400:
        return "w26:pool-init"
    for lo, hi, name, sub in fn_index:
        if lo <= pc < hi:
            return f"stock:{name}({sub})"
    return f"other:{hex(pc)}"


def run_endpoint_lifecycle():
    import bus as dma_bus
    import probe as probe_mod
    import queues as dma_queues
    import paired as paired_mod
    from dma_witness import verify as verify_dma
    from bus import COHERENT, EP, LIFE, MT, P, Peer, Trace, g, hc, l, make, rd

    probe_mod.cold.PAIR = w32_pair.cold.parent.i["RAW"]

    w32_meta = get(W32 / "PAIR.json")
    w32_syms = w32_meta["build"]["symbols"]
    code, data = w32_pair.views()["child"]
    mail, = struct.unpack_from("<I", data, 0x6328)
    need(mail == COHERENT, f"Unexpected W32 mailbox base: {hex(mail)}")

    # Use the pinned W30/W31 compiled Linux modules (mt76.ko, airoha_npu.ko, mt7996e.ko, mt76-connac-lib.ko)
    cp, _ = old.backend()
    mods = cp.modules(True)
    need(all(sha(f) == d for f, d, _, _ in mods), "Wrong pinned Linux modules")
    fn_index = load_function_index()

    with TemporaryDirectory(dir="/tmp") as tmp:
        td = Path(tmp)
        files, hooks, bindings = make(td, mods)

        from types import SimpleNamespace
        leg_top = old.base.cold.old_boot.prev.prior
        ancestor = leg_top.w22.parent_boot
        rt = ancestor.co.project_runtime(ROOT)
        ck = ROOT / "research/checkpoints"
        for extra in (
            ROOT / rt.STAGE, ck / "2026-12-04-rx-reader/workers/09-reader-reset", ck / "2026-12-04-rx-reader",
            ck / "2026-12-04-rx-staging-ingress", ck / "2026-12-04-rx-delivery",
            ancestor.OBSERVER, ancestor.COLD, ancestor.LEAVES, leg_top.w22.PARENT, leg_top.W22,
        ):
            if str(extra) not in sys.path:
                sys.path.insert(0, str(extra))
        stage = rt.stage_boot_module(ROOT)
        import reader_boot as rb
        imp = ancestor.co.scoped(rb, ROOT, stage.INGRESS, "ingress_inputs")
        parent_imp = imp.parent
        test_imp = ancestor.co.scoped(rb, ROOT, stage.DELIVERY, "boot_candidate")

        h, _ = rb.observers(ROOT, parent_imp, test_imp, mail)
        ancestor.co.initial_copy(h.cpu, parent_imp.image, SimpleNamespace(code=code, data=data))
        need(bytes(h.cpu.mem_read(BASE, len(code))) == code, "W32 CODE load mismatch")
        need(bytes(h.cpu.mem_read(0x3E900000, len(data))) == data, "W32 DATA load mismatch")

        peer = object.__new__(Peer)
        peer.gate = {"w1700k_cold_ring_gate": h.raw_cold_ring_gate[0], "w1700k_cold_ring_irq_window": h.raw_cold_ring_gate[1]}
        peer.h = h
        peer.request = mail
        peer.events = []
        peer.fw_status_masks = []
        rv = h.cpu

        # Track active wire exchange index and passive read-only observations on the 4 resource cells
        state = {"wire_idx": -1, "phase": "reset"}
        cell_events = {k: [] for k in CELLS}
        w32_setter_hits = []
        w31_reader_hits = []
        pop_hits = {"primary_0x84004c16": 0, "secondary_0x84004d80": 0}

        for cname, caddr in CELLS.items():
            def on_access(vm, access, addr, size, val, _, cname=cname, caddr=caddr, is_write=False):
                pc = vm.reg_read(UC_RISCV_REG_PC)
                v = (val & 0xFFFFFFFF) if is_write else int.from_bytes(vm.mem_read(caddr, 4), "little")
                cell_events[cname].append({
                    "kind": "write" if is_write else "read",
                    "pc": pc,
                    "pc_hex": hex(pc),
                    "owner": locate_rv32_owner(pc, fn_index, w32_syms),
                    "hart": peer.h.hart,
                    "wire_idx": state["wire_idx"],
                    "phase": state["phase"],
                    "value_sha256": digest(struct.pack("<I", v)) if v else "zero",
                })
            rv.hook_add(UC_HOOK_MEM_READ, on_access, begin=caddr, end=caddr + 3)
            rv.hook_add(UC_HOOK_MEM_WRITE, lambda *a, cb=on_access: cb(*a, is_write=True), begin=caddr, end=caddr + 3)

        for cname in ("txcheck", "pkt", "txpkt", "ba"):
            fpc = w32_syms["w32_store_" + cname]["pc"]
            rv.hook_add(UC_HOOK_CODE, lambda vm, pc, sz, _, n=cname: w32_setter_hits.append({
                "fn": "w32_store_" + n, "pc": hex(pc), "wire_idx": state["wire_idx"], "phase": state["phase"]
            }), begin=fpc, end=fpc)
        rv.hook_add(UC_HOOK_CODE, lambda vm, pc, sz, _: w31_reader_hits.append({
            "pc": hex(pc), "wire_idx": state["wire_idx"], "phase": state["phase"]
        }), begin=0x8405D02C, end=0x8405D02C)
        rv.hook_add(UC_HOOK_CODE, lambda *_: pop_hits.__setitem__("primary_0x84004c16", pop_hits["primary_0x84004c16"] + 1),
                    begin=0x84004C16, end=0x84004C16)
        rv.hook_add(UC_HOOK_CODE, lambda *_: pop_hits.__setitem__("secondary_0x84004d80", pop_hits["secondary_0x84004d80"] + 1),
                    begin=0x84004D80, end=0x84004D80)

        h.hart = 0
        h.cpu.context_restore(h.fresh)
        need(h.reset() == 0x8400420A and h.get32(g.j.STATE) == 1, "Missing fresh W32 reset")
        need(not any(peer.rings()), "Firmware starts with populated rings")

        # Wrap Peer.wire and Peer.tick to record exact wire transcript & phase tags
        wire_transcript = []
        orig_wire = peer.wire
        orig_tick = peer.tick

        def wrapped_wire(serial, req):
            idx = len(wire_transcript)
            state["wire_idx"] = idx
            words = list(struct.unpack(f"<{len(req)//4}I", req)) if len(req) % 4 == 0 else []
            func_id = words[0] if len(words) > 0 else None
            op_id = words[1] if len(words) > 1 else None
            ctrl_op = words[5] if (len(req) == 80 and len(words) > 5) else None
            state["phase"] = f"wire:{idx}:len={len(req)}:op={ctrl_op if len(req)==80 else op_id}"
            flags, reply = orig_wire(serial, req)
            rwords = list(struct.unpack(f"<{len(reply)//4}I", reply)) if len(reply) % 4 == 0 else []
            wire_transcript.append({
                "index": idx,
                "serial": serial,
                "bytes": len(req),
                "header_word0": func_id,
                "op_word1": op_id,
                "control_op": ctrl_op,
                "flags": flags,
                "reply_bytes": len(reply),
                "reply_status": rwords[9] if (len(reply) == 80 and len(rwords) > 9) else None,
                "request_sha256": digest(req),
                "reply_sha256": digest(reply),
                "active_host_fn": host.seen[-1] if host.seen else "pre-probe",
            })
            state["phase"] = f"after-wire:{idx}"
            return flags, reply

        table_pc = get(ancestor.LEAVES / "PAIR.json")["build"]["symbols"]["tables"]["pc"]
        def wrapped_tick(n):
            state["phase"] = f"sleep-tick:{n}"
            if n == 1:
                need(len(peer.events) == 6, f"Expected 6 SETs before tick 1, got {len(peer.events)}")
                need(h.run(rv.reg_read(UC_RISCV_REG_PC), [table_pc]) == table_pc and h.l2_writes * 4 == 0x40000,
                     "W32 L2 clear did not reach table boundary")
                h.l2_clear_active = False
                gate, park = h.raw_cold_ring_gate
                need(h.run(table_pc, [gate]) == gate, "W32 coordinator did not reach cold ring gate")
                need(h.run(gate, [park]) == park, "W32 coordinator did not park at cold ring irq window")
                h.contexts[0] = rv.context_save()
                for hart in range(1, 8):
                    h.worker(hart)
                h.on_core0()
            pc_now = rv.reg_read(UC_RISCV_REG_PC)
            park = h.raw_cold_ring_gate[1]
            need(pc_now == park and not any(peer.rings()), f"Unexpected coordinator state at tick {n}: {hex(pc_now)}")
            state["phase"] = f"after-tick:{n}"

        peer.wire = wrapped_wire
        peer.tick = wrapped_tick

        wire = Trace(peer, td / "wire.json")
        # Stop honestly at mt7996_mcu_init (genuine unmodeled radio MCU hardware boundary, zero fabricated READY!)
        host = paired_mod.PairHost(files, hooks, data, "mt7996_mcu_init", peer=wire)
        world = host.queue_fixture = dma_queues.World(host, peer, None)

        # Also hook key post-public-return mt76/airoha_npu lifecycle milestones
        milestones = []
        watch_syms = (
            "mt7996_pci_probe", "mt7996_mmio_probe", "mt76_alloc_device", "mt76_npu_init",
            "airoha_npu_get", "airoha_npu_wlan_init_session", "airoha_npu_wlan_init_memory",
            "airoha_npu_wlan_bind_endpoint_session", "mt7996_register_device",
            "mt7996_dma_init", "mt7996_init_tx_queues", "mt76_dma_alloc_queue",
            "airoha_npu_wlan_alloc_queue_mem", "mt7996_npu_rx_queues_init",
            "airoha_npu_wlan_rro_alloc_session", "airoha_npu_wlan_rro_open_session",
            "airoha_npu_wlan_rro_publish_session", "mt7996_mcu_init",
        )
        for sname in watch_syms:
            if sname in host.sym:
                addr = host.sym[sname][0]
                host.u.hook_add(
                    UC_HOOK_CODE,
                    lambda vm, pc, sz, _, n=sname: milestones.append({
                        "function": n,
                        "pc": hex(pc),
                        "wire_count_so_far": len(wire_transcript),
                    }),
                    begin=addr, end=addr,
                )

        # Capture exact return of mt76_npu_init!
        npu_init_ret = []
        npu_init_entry = host.sym["mt76_npu_init"][0]
        def on_npu_init(vm, pc, sz, _):
            lr = vm.reg_read(l.A[30])
            host.u.hook_add(
                UC_HOOK_CODE,
                lambda vm2, pc2, sz2, _: npu_init_ret.append({
                    "resume_pc": hex(pc2),
                    "result": hc.s32(vm2.reg_read(l.A[0])),
                    "wire_count": len(wire_transcript),
                }),
                begin=lr, end=lr,
            )
        host.u.hook_add(UC_HOOK_CODE, on_npu_init, begin=npu_init_entry, end=npu_init_entry)

        world.prepare()
        row = host.execute()

        need(host.reached and host.stop == "mt7996_mcu_init" and host.retargs[0] == MT,
             "Did not reach mt7996_mcu_init stop boundary")
        need(rd(host.u, LIFE + 2256, 8) == EP and rd(host.u, MT + 26824, 8) == P,
             "Endpoint or provider attachment missing")
        need(not host.lock, "Leaked host mutex at mt7996_mcu_init")
        dma_verified = verify_dma(world, wire, "mt7996_mcu_init", False)

        # Summarize per-cell downstream resource observations!
        downstream = {}
        for cname, evs in cell_events.items():
            reads = [e for e in evs if e["kind"] == "read"]
            writes = [e for e in evs if e["kind"] == "write"]
            post_session_reads = [e for e in reads if e["wire_idx"] >= 10]
            by_owner = defaultdict(int)
            for e in reads:
                by_owner[f"{e['owner']}@{e['pc_hex']}"] += 1
            downstream[cname] = {
                "sram_addr": hex(CELLS[cname]),
                "total_events": len(evs),
                "total_writes": len(writes),
                "total_reads": len(reads),
                "post_session_reads": len(post_session_reads),
                "write_pcs": sorted({f"{e['owner']}@{e['pc_hex']}" for e in writes}),
                "read_sites": dict(sorted(by_owner.items())),
                "sample_post_session_reads": post_session_reads[:8],
            }

        endpoint_doc = {
            "schema": "w33-mt76-endpoint-lifecycle/v1",
            "physical": False,
            "fabricated_radio_ready": False,
            "firmware_pair_generation": W32.name,
            "w32_pair_sha256": sha(W32 / "PAIR.json"),
            "w32_code_sha256": w32_meta["build"]["code"],
            "modules": {f.name: d for f, d, _, _ in mods},
            "stop_boundary": {
                "function": "mt7996_mcu_init",
                "reason": "Genuine unmodeled MT7996 radio MCU hardware boundary; no fabricated READY or physical radio replies",
                "primary_pci_probe_returned": False,
            },
            "mt76_npu_init_returns": npu_init_ret,
            "endpoint_bound": host.functions.get("airoha_npu_wlan_bind_endpoint_session", 0),
            "milestones_summary": [m["function"] for m in milestones],
            "milestone_count": len(milestones),
            "wire_count": len(wire_transcript),
            "wires": wire_transcript,
            "queues": [{"name": r["name"], "n": r["n"], "bar": hex(r["bar"]) if isinstance(r.get("bar"), int) else r.get("bar"), "rc": r.get("rc")} for r in world.rows],
            "queue_count": len(world.rows),
            "coherent_allocations": len(world.mem.allocs),
            "stream_pages": world.mem.stream_pages,
            "bar_write_count": len(row["bar_writes"]),
            "hif_companion_actions": host.hif_actions,
            "recognition": host.recognition,
            "rv32_windows": peer.rings(),
            "rv32_fw_status_masks": peer.fw_status_masks,
            "rv32_parked_words": g.j.words(rv, g.j.STATE + 20, 8),
            "rv32_w32_c_setter_hits": w32_setter_hits,
            "rv32_w31_c_reader_hit_count": len(w31_reader_hits),
            "rv32_rx_pop_hits": pop_hits,
            "dma_witness_verified": dma_verified,
        }

        downstream_doc = {
            "schema": "w33-downstream-resources/v1",
            "physical": False,
            "w32_pair_sha256": sha(W32 / "PAIR.json"),
            "wire_count": len(wire_transcript),
            "cells": downstream,
        }
        return endpoint_doc, downstream_doc


def write_report(ep: dict, ds: dict):
    lines = [
        "# W33: `mt76` Endpoint Lifecycle Past Public Provider Return on Live W32 RV32 Guest",
        "",
        "- **Date:** 2026-12-07",
        "- **Status:** Offline compiled AArch64 (`mt7996e.ko`, `mt76.ko`, `airoha_npu.ko`, `mt76-connac-lib.ko`) paired with live reset-started 8-hart **W32** RV32 guest (`physical: false`, `fabricated_radio_ready: false`).",
        f"- **W32 CODE SHA-256:** `{ep['w32_code_sha256']}`",
        f"- **Honest stop boundary:** `{ep['stop_boundary']['function']}` — {ep['stop_boundary']['reason']}.",
        "",
        "## Lifecycle Progression Past W31/W32 Public Provider Return",
        "",
        f"- `airoha_npu_wlan_bind_endpoint_session` entered: **{ep['endpoint_bound']}** time(s).",
        f"- `mt76_npu_init` returned to `mt7996_pci_probe`: `{ep['mt76_npu_init_returns']}`.",
        f"- Total live RV32 NPU mailbox exchanges executed: **{ep['wire_count']}** (up from 10 in W31/W32 bounded public-return!).",
        f"- Total compiled `mt76`/`mt7996` queues constructed: **{ep['queue_count']}**, coherent DMA allocations: **{ep['coherent_allocations']}**, streaming pages: **{ep['stream_pages']}**, BAR0 MMIO writes: **{ep['bar_write_count']}**.",
        f"- Companion dual-HIF recognition & setup: `{ep['recognition']}` ({len(ep['hif_companion_actions'])} companion PCI actions).",
        f"- W32 freestanding C setter calls observed: `{[x['fn'] for x in ep['rv32_w32_c_setter_hits']]}`; W31 C reader calls: **{ep['rv32_w31_c_reader_hit_count']}**.",
        f"- Runtime RX ID pop calls observed during endpoint/DMA init: `{ep['rv32_rx_pop_hits']}`.",
        "",
        "## Downstream Four-Cell Resource Observations (`DOWNSTREAM_RESOURCES.json`)",
        "",
        "| Cell | SRAM Address | Total Writes | Total Reads | Post-Session Reads (`wire >= 10`) | Read Sites |",
        "|---|---|---:|---:|---:|---|",
    ]
    for cname in ("txcheck", "pkt", "txpkt", "ba"):
        c = ds["cells"][cname]
        sites = ", ".join(f"`{k}` ({v})" for k, v in c["read_sites"].items()) or "none"
        lines.append(
            f"| `{cname}` | `{c['sram_addr']}` | {c['total_writes']} | {c['total_reads']} | "
            f"{c['post_session_reads']} | {sites} |"
        )
    lines += [
        "",
        "## Honest Boundary",
        "",
        "Stops cleanly at `mt7996_mcu_init` before unmodeled MT7996 radio MCU firmware execution. Does not fabricate radio `READY`, physical GIC SPI 118/119 assertion, physical DMA/TXFREE retirement, or board traffic.",
        "",
    ]
    (HERE / "REPORT.md").write_text("\n".join(lines))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    ep, ds = run_endpoint_lifecycle()
    for fname, doc in (("ENDPOINT.json", ep), ("DOWNSTREAM_RESOURCES.json", ds)):
        txt = json.dumps(doc, indent=2, sort_keys=True) + "\n"
        out = HERE / fname
        if a.write:
            out.write_text(txt)
        else:
            need(out.read_text() == txt, f"Mismatch in {fname}")
    if a.write:
        write_report(ep, ds)
    print(f"W33 OK: {ep['wire_count']} wires, {ep['queue_count']} queues, stop={ep['stop_boundary']['function']}, "
          f"pops={ep['rv32_rx_pop_hits']}", flush=True)


if __name__ == "__main__":
    main()
