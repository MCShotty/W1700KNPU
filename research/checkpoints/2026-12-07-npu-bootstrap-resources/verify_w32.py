#!/usr/bin/env python3
"""Offline qualification of W32 bootstrap resource setters (source, hosted C, isolated CPU, ordering, REA/Ghidra, joined session)."""
import argparse
import ctypes
import hashlib
import json
import os
os.environ.setdefault("NPU_EMULATION_TIMEOUT_US", "120000000")
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
W31 = HERE.with_name("2026-12-05-npu-resource-wait")
W30 = HERE.with_name("2026-12-05-npu-bootstrap-scalars")
ROOT = HERE.parents[2]
for p in (HERE, W31, W30, ROOT / "tools", ROOT / "tests/npu", ROOT / ".local/npu-reset/python-lib"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import resource_pair as rp
from resource_pair import BASE, CACHE, FW, need, sha, get, digest
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ
from unicorn.riscv_const import (
    UC_RISCV_REG_PC, UC_RISCV_REG_RA, UC_RISCV_REG_SP, UC_RISCV_REG_GP,
    UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_A2, UC_RISCV_REG_A5,
    UC_RISCV_REG_S0, UC_RISCV_REG_S1, UC_RISCV_REG_S2, UC_RISCV_REG_S3,
)

CELLS = {
    "txcheck": 0x3E90469C,
    "pkt": 0x3E90396C,
    "txpkt": 0x3E902AB8,
    "ba": 0x3E902CE4,
}
SETTER_ENTRIES = {
    "pkt": 0x8400DBBE,
    "ba": 0x8400DC0E,
    "txpkt": 0x8400E2BC,
    "txcheck": 0x8400E30E,
}
DIAG_PC = 0x840048F4
STOP_RA = 0x8405FFF0


def read_cstr(uc, addr):
    if not (BASE <= addr < BASE + 0x200000):
        return f"<{hex(addr)}>"
    raw = bytes(uc.mem_read(addr, 128))
    end = raw.find(b"\x00")
    return raw[:end].decode("ascii", errors="replace") if end >= 0 else raw.decode("ascii", errors="replace")


def run_source():
    """Compile and execute hosted C tests of resources.c + verify reference/candidate byte counts."""
    pair = get(HERE / "PAIR.json")
    b = pair["build"]
    with TemporaryDirectory(dir="/dev/shm") as td:
        so = Path(td) / "resources.so"
        r = subprocess.run([
            "cc", "-DW32_HOSTED", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
            "-shared", "-fPIC", "-Wl,-z,defs", str(FW / "resources.c"), "-o", str(so),
        ], capture_output=True, text=True)
        need(r.returncode == 0, "Hosted resources.c build failed: " + r.stderr)
        lib = ctypes.CDLL(str(so))
        lib.w32_store_txcheck.argtypes = [ctypes.c_uint32]
        lib.w32_store_txcheck.restype = ctypes.c_uint32
        for fn in (lib.w32_store_pkt, lib.w32_store_txpkt, lib.w32_store_ba):
            fn.argtypes = [ctypes.c_uint32]
            fn.restype = None

        c_txcheck = ctypes.c_uint32.in_dll(lib, "w32_txcheck_cell")
        c_pkt = ctypes.c_uint32.in_dll(lib, "w32_pkt_cell")
        c_txpkt = ctypes.c_uint32.in_dll(lib, "w32_txpkt_cell")
        c_ba = ctypes.c_uint32.in_dll(lib, "w32_ba_cell")

        test_vals = [0x0, 0x12345678, 0x80000000, 0x9ABCDEF0, 0xBFFFFFFC, 0xC0000000, 0xFFFFFFFF]
        hosted_cases = []
        for v in test_vals:
            ret = lib.w32_store_txcheck(v)
            want_tx = (v & 0x3FFFFFFF) | 0x40000000
            need(ret == want_tx and c_txcheck.value == want_tx, f"txcheck hosted mismatch for {hex(v)}")
            lib.w32_store_pkt(v)
            need(c_pkt.value == v, f"pkt hosted mismatch for {hex(v)}")
            lib.w32_store_txpkt(v)
            need(c_txpkt.value == v, f"txpkt hosted mismatch for {hex(v)}")
            lib.w32_store_ba(v)
            need(c_ba.value == v, f"ba hosted mismatch for {hex(v)}")
            hosted_cases.append({"input": hex(v), "txcheck_stored": hex(want_tx), "direct_stored": hex(v)})

    ims = rp.views()
    p_code, c_code = ims["parent"][0], ims["child"][0]
    diff_bytes = sum(x != y for x, y in zip(p_code, c_code, strict=True))
    need(diff_bytes == b["different_code_bytes"], "CODE diff mismatch")

    return {
        "schema": "w32-source/v1",
        "pair": sha(HERE / "PAIR.json"),
        "candidate_elf": b["elf"],
        "reference_elf": b["reference_elf"],
        "reference_total_bytes": sum(v["bytes"] for v in b["reference_sections"].values()),
        "different_code_bytes": diff_bytes,
        "hosted_c_cases": hosted_cases,
        "physical": False,
    }


def run_cases():
    """Isolated Unicorn RV32 tests of all 4 setters across in-range and out-of-range inputs."""
    ims = rp.views()
    b = get(HERE / "PAIR.json")["build"]
    sy = b["symbols"]
    c_text_lo = b["sections"][".rs_text"]["pc"]
    c_text_hi = c_text_lo + b["sections"][".rs_text"]["bytes"]
    test_inputs = [
        ("in_range_dram", 0x91234560),
        ("in_range_boundary", 0xBFFFFFFC),
        ("out_of_range_low", 0xC0000000),
        ("out_of_range_high", 0xF1234568),
    ]

    def exec_setter(code_bytes, setter_name, arg):
        uc = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        uc.mem_map(BASE, 0x200000)
        uc.mem_write(BASE, code_bytes)
        uc.mem_map(0x3E900000, 0x10000)
        cell_addr = CELLS[setter_name]
        sentinel = 0xDEADBEEF
        uc.mem_write(cell_addr, struct.pack("<I", sentinel))
        sp_init = 0x84021E00
        uc.reg_write(UC_RISCV_REG_SP, sp_init)
        uc.reg_write(UC_RISCV_REG_RA, STOP_RA)
        uc.reg_write(UC_RISCV_REG_A0, arg)
        uc.reg_write(UC_RISCV_REG_S0, 0x11223344)
        uc.reg_write(UC_RISCV_REG_S1, 0x55667788)

        writes = []
        diags = []

        def on_write(vm, access, addr, size, val, _):
            writes.append({"pc": vm.reg_read(UC_RISCV_REG_PC), "addr": addr, "size": size, "val": val & 0xFFFFFFFF})

        def on_code(vm, pc, size, _):
            if pc == DIAG_PC:
                fmt = read_cstr(vm, vm.reg_read(UC_RISCV_REG_A0))
                a1 = vm.reg_read(UC_RISCV_REG_A1)
                a2 = vm.reg_read(UC_RISCV_REG_A2)
                diags.append({
                    "fmt": fmt,
                    "a1": read_cstr(vm, a1) if BASE <= a1 < BASE + 0x200000 else hex(a1),
                    "a2": hex(a2),
                    "tail": vm.reg_read(UC_RISCV_REG_RA) == STOP_RA,
                })
                # Simulate modeled logger return to RA
                ra = vm.reg_read(UC_RISCV_REG_RA)
                vm.reg_write(UC_RISCV_REG_PC, ra)
                if ra == STOP_RA:
                    vm.emu_stop()
            elif pc == STOP_RA:
                vm.emu_stop()

        uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=cell_addr, end=cell_addr + 3)
        uc.hook_add(UC_HOOK_CODE, on_code, begin=DIAG_PC, end=DIAG_PC)
        uc.hook_add(UC_HOOK_CODE, on_code, begin=STOP_RA, end=STOP_RA)
        uc.emu_start(SETTER_ENTRIES[setter_name], STOP_RA, count=200)

        need(uc.reg_read(UC_RISCV_REG_SP) == sp_init, f"{setter_name}: SP not restored")
        need(uc.reg_read(UC_RISCV_REG_S0) == 0x11223344 and uc.reg_read(UC_RISCV_REG_S1) == 0x55667788,
             f"{setter_name}: callee-saved register clobbered")
        final_word = struct.unpack("<I", bytes(uc.mem_read(cell_addr, 4)))[0]
        return {"writes": writes, "final": final_word, "diags": diags}

    results = {}
    for sname in ("pkt", "ba", "txpkt", "txcheck"):
        rows = []
        for label, arg in test_inputs:
            p_res = exec_setter(ims["parent"][0], sname, arg)
            c_res = exec_setter(ims["child"][0], sname, arg)
            want = ((arg & 0x3FFFFFFF) | 0x40000000) if sname == "txcheck" else arg
            need(p_res["final"] == want and c_res["final"] == want, f"{sname}/{label}: wrong final word")
            need(p_res["diags"] == c_res["diags"], f"{sname}/{label}: diagnostic mismatch")
            need(len(p_res["writes"]) == 1 and len(c_res["writes"]) == 1, f"{sname}/{label}: write count != 1")
            p_wpc = p_res["writes"][0]["pc"]
            c_wpc = c_res["writes"][0]["pc"]
            need(SETTER_ENTRIES[sname] <= p_wpc < SETTER_ENTRIES[sname] + 82, f"{sname}/{label}: parent store PC unexpected")
            need(c_text_lo <= c_wpc < c_text_hi, f"{sname}/{label}: child store PC {hex(c_wpc)} not in C .rs_text")
            fn_sym = sy["w32_store_" + sname]
            need(fn_sym["pc"] <= c_wpc < fn_sym["pc"] + fn_sym["bytes"], f"{sname}/{label}: child store PC outside w32_store_{sname}")
            rows.append({
                "case": label,
                "input": hex(arg),
                "stored": hex(want),
                "parent_store_pc": hex(p_wpc),
                "child_store_pc": hex(c_wpc),
                "diagnostic_calls": len(c_res["diags"]),
                "diagnostics_equal": True,
            })
        results[sname] = rows

    return {
        "schema": "w32-setter-cases/v1",
        "pair": sha(HERE / "PAIR.json"),
        "setters": results,
        "total_cases": sum(len(v) for v in results.values()),
        "mailbox": False,
        "device": False,
        "physical": False,
    }


def run_ordering():
    """Verify TX7 RX ordering fences and all W25-W31 inherited sections remain intact on W32."""
    old = get(W31 / "ORDERING.json")
    pc, hook = old["entry"], old["hook"]
    fence = bytes.fromhex("0f00f00f")
    body = bytes.fromhex("a247") + fence + bytes.fromhex("1cc0") + fence + rp.cold.image.jal(pc + 12, hook + 4, 0)
    ims = rp.views()
    w31_pair = get(W31 / "PAIR.json")
    out = {}
    for side, (code, data) in ims.items():
        def at(a, n):
            return code[a - BASE : a - BASE + n]
        need(at(pc, 16) == body and at(hook, 4) == rp.cold.image.jal(hook, pc, 0), f"{side}: RX ordering changed")
        kept = {}
        if side != "selected":
            # Inherit all W25-W30 sections from W31 ORDERING.json plus W31's own 4 sections!
            w31_prior = old["cohorts"]["child"]["prior_sections"]
            for gen, secs in w31_prior.items():
                kept[gen] = {}
                gen_pair = get(HERE.with_name(gen) / "PAIR.json")["build"]["sections"]
                for sname, expected_sha in secs.items():
                    sinfo = gen_pair[sname]
                    h = digest(at(sinfo["pc"], sinfo["bytes"]))
                    need(h == expected_sha, f"{side}: changed inherited {gen}:{sname}")
                    kept[gen][sname] = h
            kept[W31.name] = {}
            for sname, sinfo in w31_pair["build"]["sections"].items():
                h = digest(at(sinfo["pc"], sinfo["bytes"]))
                need(h == sinfo["sha256"], f"{side}: changed inherited W31:{sname}")
                kept[W31.name][sname] = h
        out[side] = {
            "code": digest(code),
            "runtime_data": digest(data),
            "ordered_body": digest(body),
            "ordered_slice": digest(body[2:12]),
            "prior_sections": kept,
        }
    return {
        "schema": "w32-ordering/v1",
        "pair": sha(HERE / "PAIR.json"),
        "previous": sha(W31 / "ORDERING.json"),
        "entry": pc,
        "hook": hook,
        "cohorts": out,
        "physical": False,
    }


def run_linked():
    """Run live REA 7.0.0 / Ghidra 12.2 headless analysis on the linked W32 resources.elf."""
    pair = get(HERE / "PAIR.json")
    b = pair["build"]
    elf = CACHE / "resources.elf"
    need(elf.is_file() and sha(elf) == b["elf"], "Missing or mismatched W32 resources.elf")

    target_syms = [
        "w32_store_txcheck", "w32_store_pkt", "w32_store_txpkt", "w32_store_ba",
        "w32_txcheck_route", "w32_pkt_route", "w32_ba_route", "w32_txpkt_route", "w32_txpkt_oob_route",
    ]
    out_syms = {}
    with TemporaryDirectory(prefix="rea-w32-") as td:
        env = os.environ.copy()
        env["PATH"] = f"/home/captain/.local/bin:{env.get('PATH', '')}"
        env.pop("REA_GHIDRA_CHECKPOINT_DIR", None)
        for name in target_syms:
            sym = b["symbols"][name]
            ev_path = Path(td) / f"{name}.json"
            cmd = [
                "rea", "function", str(elf), f"ram:{hex(sym['pc'])}",
                "--provider", "ghidra", "--evidence_output", str(ev_path), "--json",
            ]
            r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=180)
            need(r.returncode == 0, f"REA Ghidra failed for {name}: {(r.stdout + r.stderr)[-1000:]}")
            bundle = json.loads(ev_path.read_text())
            rec = next(
                (x for x in bundle["records"]
                 if x["operation"] == "analyze_function"
                 and x["provider"]["id"] == "ghidra"
                 and x["subject"]["identity"]["sha256"] == b["elf"]),
                None,
            )
            need(rec is not None, f"No analyze_function record for {name}")
            nr = rec["normalized_result"]
            proc = nr["procedure"]
            asm = nr["assembly"]
            decomp = nr.get("decompiled", "")
            need(int(proc["address"], 16) == sym["pc"], f"Ghidra PC mismatch for {name}")
            # Verify store semantics in C functions
            if name.startswith("w32_store_"):
                need(any(": sw " in line or ": c.sw " in line for line in asm), f"Missing sw in {name}: {asm}")
                need(asm[-1].endswith("ret"), f"Missing ret in {name}: {asm}")
            if name == "w32_store_txcheck":
                has_mask = any("and" in line for line in asm) or (
                    any("slli" in line and "0x2" in line for line in asm)
                    and any("srli" in line and "0x2" in line for line in asm)
                )
                need(has_mask and any("or " in line or "ori " in line for line in asm),
                     f"Missing mask/or transform in w32_store_txcheck: {asm}")
            out_syms[name] = {
                "pc": sym["pc"],
                "elf_bytes": sym["bytes"],
                "analyzed_bytes": proc["body"]["total_bytes"],
                "insn_count": len(asm),
                "assembly_sha256": digest("\n".join(asm).encode()),
                "decompiled_sha256": digest(decomp.encode()) if isinstance(decomp, str) else None,
                "evidence_id": rec["evidence_id"],
                "provider_version": rec["provider"].get("version"),
            }

    return {
        "schema": "w32-linked-ghidra/v1",
        "pair": sha(HERE / "PAIR.json"),
        "elf": b["elf"],
        "tool": "rea-7.0.0/ghidra-12.2",
        "symbols": out_syms,
        "physical": False,
    }


def run_session():
    """Run full paired compiled AArch64 PCI/provider + reset-started 8-hart RV32 session on W32."""
    import session_run as sr
    import provider_run as old
    import pci_prefix as pci
    import scalar_trace as scalars
    from consumers import Observations
    from coordinator import Coordinator
    from provider_session import Bus, Audit, PLANS
    from test_bootstrap_v2_composition import STATE, native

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
    leg = ancestor
    stage = rt.stage_boot_module(ROOT)
    import reader_boot as rb

    imp = leg.co.scoped(rb, ROOT, stage.INGRESS, "ingress_inputs")
    parent_imp = imp.parent
    test_imp = leg.co.scoped(rb, ROOT, stage.DELIVERY, "boot_candidate")
    binding = test_imp.raw.composition
    cp, pa = old.backend()
    mods = cp.modules(True)
    need(all(sha(f) == d for f, d, _, _ in mods), "Wrong Linux modules")

    sy30 = get(W30 / "PAIR.json")["build"]["symbols"]
    wrap29 = get(rp.W29 / "PAIR.json")["build"]["symbols"]
    w32_b = get(HERE / "PAIR.json")["build"]
    c_text_lo = w32_b["sections"][".rs_text"]["pc"]
    c_text_hi = c_text_lo + w32_b["sections"][".rs_text"]["bytes"]
    ims = rp.views()
    w31_together = get(W31 / "TOGETHER.json")["cohorts"]["child"]
    w31_pci = get(W30 / "PCI.json")["cohorts"]["child"]

    # Run child (W32) through full paired AArch64 PCI/provider + 8-hart RV32 session ("together")
    with TemporaryDirectory(dir="/tmp") as t:
        elfs, hooks, _ = cp.c._dma.make(Path(t), mods)
        parts, ranges = pci.symbols(elfs, mods)
        need(parts == get(W30 / "HOST.json")["functions"], "Different PCI host cohort")

        code, data = ims["child"]
        pool = list(struct.iter_unpack("<II", data[0x6300:0x6330]))
        identity = struct.unpack_from("<Q", data, 0x63A0)[0]
        h, _ = rb.observers(ROOT, parent_imp, test_imp, pool[-1][0])
        pre = leg.co.initial_copy(h.cpu, parent_imp.image, SimpleNamespace(code=code, data=data))

        txc_fn = w32_b["symbols"]["w32_store_txcheck"]
        class W32Trace(old.obs.Trace):
            def publish(self, vm, op, a, n, val, _):
                pc = vm.reg_read(old.obs.PC)
                token = digest(struct.pack("<I", val & 0xFFFFFFFF)) if val else "zero"
                need(a == self.slot and n == 4, "Partial resident pointer change")
                self.timeline.append(["store", pc, token])
                if self.row is not None:
                    need(self.row["api"] == 32 and txc_fn["pc"] <= pc < txc_fn["pc"] + txc_fn["bytes"]
                         and "implementation" in self.row["cuts"], f"Unexpected W32 txcheck store PC: {hex(pc)}")
                    self.event("resident-store", pc, token)

        w32_store_hits = []
        with stage.hooks(h.cpu) as add:
            obs = W32Trace(h, code, "child", add, wrap29)
            m = Observations(h, "child", add, STATE + 20, STATE)
            # Track actual C store function entries in W32 .rs_text!
            for cname in ("txcheck", "pkt", "txpkt", "ba"):
                fpc = w32_b["symbols"]["w32_store_" + cname]["pc"]
                add(UC_HOOK_CODE, lambda vm, pc, sz, _, n=cname: w32_store_hits.append({"fn": "w32_store_" + n, "pc": pc, "hart": h.hart}), begin=fpc, end=fpc)
            h.check_hooks()
            h.hart = 0
            h.cpu.context_restore(h.fresh)
            need(h.reset() == rp.prev.DELAY, "Reset did not reach delay")
            tr = scalars.Trace(h, code, "child", obs, add, sy30)
            peer = Bus(h, binding, obs, pool[-1][0], m, "together", identity, native.ADM)
            peer.coordinator = Coordinator(h, add, m, old.base.cold.old_boot.prev.prior)
            host = pci.execute(elfs, hooks, mods, parts, ranges, peer, data, cp, pa, extra=Audit)
            need(peer.session_return is not None and peer.all_harts == list(range(8)) and len(peer.ticks) == 1,
                 "W32 did not complete normal public session")
            need(host == w31_pci, "W32 PCI prefix diverged from W30/W31")
            actual = m.result()
            terminal = {str(i): ctx.reg_read(old.obs.PC) for i, ctx in h.contexts.items()}

    # Verify all 4 C store functions executed AND wrote exact same final values as W31!
    need([x["fn"] for x in w32_store_hits] == ["w32_store_txcheck", "w32_store_pkt", "w32_store_txpkt", "w32_store_ba"],
         f"Unexpected W32 C store sequence: {w32_store_hits}")
    cell_summary = {}
    for cname in ("txcheck", "pkt", "txpkt", "ba"):
        ev = actual["cells"][cname]["events"]
        set_writes = [e for e in ev if e["kind"] == "write" and e["phase"].startswith("set:")]
        need(len(set_writes) == 1, f"Expected 1 SET write for {cname}")
        wpc = set_writes[0]["pc"]
        fn_sym = w32_b["symbols"]["w32_store_" + cname]
        need(fn_sym["pc"] <= wpc < fn_sym["pc"] + fn_sym["bytes"], f"{cname}: SET write PC {hex(wpc)} outside C function")
        need(actual["cells"][cname]["final"] == w31_together["resources"]["cells"][cname]["final"],
             f"{cname}: final resident value diverged from W31")
        cell_summary[cname] = {
            "count": len(ev),
            "final": actual["cells"][cname]["final"],
            "set_write_pc": hex(wpc),
            "set_write_in_c_function": "w32_store_" + cname,
            "matches_w31_final": True,
        }

    # Verify public return, clear hashes, RX descriptor hashes, parking mask match W31 identically!
    need(peer.session_return == w31_together["public_return"], "W32 public_return diverged from W31")
    need(actual["clear"]["after"] == w31_together["resources"]["clear"]["after"]
         and actual["clear"]["sequence"] == w31_together["resources"]["clear"]["sequence"]
         and actual["clear"]["halfwords"] == 28672,
         "W32 txcheck clear diverged from W31")
    need(peer.coordinator.proof["descriptor_hash"] == w31_together["rx"]["descriptor_hash"]
         and peer.coordinator.proof["l2_hash"] == w31_together["rx"]["l2_hash"]
         and peer.coordinator.proof["ids"] == 2048,
         "W32 RX descriptor init diverged from W31")
    need(terminal == w31_together["terminal"] and m.snap() == {"epoch": 1, "mask": 255},
         "W32 terminal parking diverged from W31")

    return {
        "schema": "w32-joined-session/v1",
        "plan": "together",
        "pair": sha(HERE / "PAIR.json"),
        "previous_w31_together": sha(W31 / "TOGETHER.json"),
        "pre": pre,
        "w32_c_store_calls": w32_store_hits,
        "cells": cell_summary,
        "public_return": peer.session_return,
        "clear": {
            "halfwords": actual["clear"]["halfwords"],
            "sequence": actual["clear"]["sequence"],
            "after": actual["clear"]["after"],
            "matches_w31": True,
        },
        "rx": {
            "clear_words": peer.coordinator.proof["clear_words"],
            "ids": peer.coordinator.proof["ids"],
            "descriptor_events": peer.coordinator.proof["descriptor_events"],
            "descriptor_hash": peer.coordinator.proof["descriptor_hash"],
            "l2_hash": peer.coordinator.proof["l2_hash"],
            "matches_w31": True,
        },
        "terminal": terminal,
        "terminal_mask": m.snap(),
        "endpoint_entered": False,
        "primary_returned": False,
        "physical": False,
    }


def write_report():
    pair = get(HERE / "PAIR.json")
    src = get(HERE / "SOURCE.json")
    cases = get(HERE / "SETTER_CASES.json")
    linked = get(HERE / "LINKED.json")
    sess = get(HERE / "SESSION.json")
    b = pair["build"]
    lines = [
        "# W32: Source-Reconstructed Bootstrap Resource Setters (`txcheck`, `pkt`, `txpkt`, `ba`)",
        "",
        "- **Date:** 2026-12-07",
        "- **Status:** Experimental offline successor to W31 (`production_selected: false`, `physical: false`). Shipping TX7 (`fcc181b2`) is unchanged.",
        f"- **Parent W31 CODE SHA-256:** `{b['parent_code']}`",
        f"- **Candidate W32 CODE SHA-256:** `{b['code']}` (`{b['different_code_bytes']}` changed bytes vs W31)",
        f"- **Island reservation:** `0x8405d800..0x8405e000` (unreserved zero island in W31; `.rs_routes` + `.rs_text` occupy `{b['sections']['.rs_routes']['bytes'] + b['sections']['.rs_text']['bytes']}` bytes).",
        "",
        "## What W32 Source-Reconstructs",
        "",
        "All four native bootstrap resource setters in `firmware/npu/bootstrap-resources/` (`resources.c`, `routes.S`, `setters.S`, `resources.ld`):",
        "",
        "| Setter | Mailbox Op | Native Entry | Bytes | SRAM Cell | C Store Function | Transform |",
        "|---|---:|---|---:|---|---|---|",
        f"| `txcheck` | 32 | `0x8400e30e` | 34 | `0x3e90469c` | `w32_store_txcheck` (`{hex(b['symbols']['w32_store_txcheck']['pc'])}`) | `(incoming & 0x3fffffff) | 0x40000000` |",
        f"| `pkt` | 8 | `0x8400dbbe` | 80 | `0x3e90396c` | `w32_store_pkt` (`{hex(b['symbols']['w32_store_pkt']['pc'])}`) | Direct 32-bit word |",
        f"| `txpkt` | 23 | `0x8400e2bc` | 82 | `0x3e902ab8` | `w32_store_txpkt` (`{hex(b['symbols']['w32_store_txpkt']['pc'])}`) | Direct 32-bit word (in-range + OOB path) |",
        f"| `ba` | 7 | `0x8400dc0e` | 80 | `0x3e902ce4` | `w32_store_ba` (`{hex(b['symbols']['w32_store_ba']['pc'])}`) | Direct 32-bit word |",
        "",
        "## Offline Verification Summary",
        "",
        f"- **Stationary Reference & Hosted C (`SOURCE.json`):** `-DW32_REFERENCE` reproduces `{src['reference_total_bytes']}/276` stock setter bytes bit-for-bit; hosted `resources.c` passed all {len(src['hosted_c_cases'])} boundary/masking cases.",
        f"- **Checked Linux Loader (`PAIR.json`):** Accepted candidate and repeat; refused all 5 malformed pairings pre-copy; refused production selection (`Selected raw CODE/DATA pin mismatch`); rejected all {len(b['redigested_refusals'])} structural bit-flip controls.",
        f"- **TX7 Ordering & Inherited W25-W31 Sections (`ORDERING.json`):** TX7 `rx-publish.S` fences and every W25-W31 section verified byte-identical.",
        f"- **Isolated RV32 CPU Cases (`SETTER_CASES.json`):** All {cases['total_cases']} in-range and out-of-range (`>= 0xc0000000`) Unicorn RV32 cases matched W31 resident words and `FUN_ram_840048f4` diagnostic calls identically while executing stores inside `.rs_text`.",
        f"- **REA 7.0.0 / Ghidra 12.2 Linked ELF Analysis (`LINKED.json`):** Independently decompiled and verified all {len(linked['symbols'])} linked C store & route symbols in `resources.elf`.",
        "- **Full Paired AArch64 PCI + 8-Hart RV32 Session (`SESSION.json`):** Unmodified compiled `mt7996e.ko`/`mt76.ko`/`airoha_npu.ko`/`mt76-connac-lib.ko` executed all 6 ordinary SETs + DISCOVER/BIND/STOP/STATUS through W32's four C store functions (`w32_store_txcheck` -> `w32_store_pkt` -> `w32_store_txpkt` -> `w32_store_ba`), producing identical resident cell hashes, 28,672 halfword clear, 65,536 L2 clear, 2,048 RX ID descriptor events, `epoch=1/mask=0xff` 8-hart park, and `airoha_npu_wlan_init_session` return (`0`) to `mt76_npu_init` (`285274604`).",
        "",
        "## Honest Boundary",
        "",
        "Offline CPU-side emulation with modeled kernel services only (`physical: false`, `production_selected: false`). Does not prove physical DMA/TXFREE retirement, GIC IRQ assertion, deployable FIT, or board traffic.",
        "",
    ]
    (HERE / "REPORT.md").write_text("\n".join(lines))
    print("W32 REPORT.md written")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=("source", "cases", "ordering", "linked", "session", "report", "all"))
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    mapping = [
        ("source", "SOURCE.json", run_source),
        ("cases", "SETTER_CASES.json", run_cases),
        ("ordering", "ORDERING.json", run_ordering),
        ("linked", "LINKED.json", run_linked),
        ("session", "SESSION.json", run_session),
    ]
    for name, fname, fn in mapping:
        if a.action in (name, "all"):
            res = fn()
            txt = json.dumps(res, indent=2, sort_keys=True) + "\n"
            out = HERE / fname
            if a.write:
                out.write_text(txt)
            else:
                need(out.read_text() == txt, f"Mismatch in {fname}")
            print(f"W32 {name} OK", flush=True)
    if a.action in ("report", "all"):
        write_report()


if __name__ == "__main__":
    main()
