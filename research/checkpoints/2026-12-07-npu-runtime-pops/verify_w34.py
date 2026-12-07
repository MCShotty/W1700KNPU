#!/usr/bin/env python3
"""Offline qualification of W34 runtime primary & secondary RX ID pops (source, CPU cases, W25/W27 round-trips, W24 outer RX, ordering, REA/Ghidra)."""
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

HERE = Path(__file__).resolve().parent
W32 = HERE.with_name("2026-12-07-npu-bootstrap-resources")
W31 = HERE.with_name("2026-12-05-npu-resource-wait")
W30 = HERE.with_name("2026-12-05-npu-bootstrap-scalars")
W24 = HERE.with_name("2026-12-05-npu-outer-service")
ROOT = HERE.parents[2]
for p in (HERE, W32, W31, W30, W24, ROOT / "tools", ROOT / "tests/npu", ROOT / ".local/npu-reset/python-lib"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import pop_pair as pp
from pop_pair import BASE, CACHE, FW, need, sha, get, digest
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import (
    UC_RISCV_REG_PC, UC_RISCV_REG_RA, UC_RISCV_REG_SP, UC_RISCV_REG_GP,
    UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_S0, UC_RISCV_REG_S1,
    UC_RISCV_REG_MHARTID,
)

GP_VAL = 0x3E9013A8
PRI_PUT = 0x84004B96
PRI_POP = 0x84004C16
SEC_PUT = 0x84004D0E
SEC_POP = 0x84004D80
STOP_RA = 0x8405FFF0


class HostedEnv(ctypes.Structure):
    _fields_ = [
        ("hart", ctypes.c_uint32),
        ("lock_id", ctypes.c_uint32),
        ("lock_acquire_addr", ctypes.c_uint32),
        ("lock_acquire_val", ctypes.c_uint32),
        ("lock_poll_addr", ctypes.c_uint32),
        ("lock_release_addr", ctypes.c_uint32),
        ("lock_release_val", ctypes.c_uint32),
        ("pri_head", ctypes.c_uint16),
        ("pri_tail", ctypes.c_uint16),
        ("pri_limit", ctypes.c_uint32),
        ("pri_pop_total", ctypes.c_uint32),
        ("pri_table", ctypes.POINTER(ctypes.c_int16)),
        ("pri_stats_pop", ctypes.c_uint32),
        ("pri_stats_empty", ctypes.c_uint32),
        ("sec_head", ctypes.c_uint16),
        ("sec_tail", ctypes.c_uint16),
        ("sec_pop_total", ctypes.c_uint32),
        ("sec_table", ctypes.POINTER(ctypes.c_int16)),
        ("sec_stats_pop", ctypes.c_uint32),
        ("sec_stats_empty", ctypes.c_uint32),
        ("has_stats", ctypes.c_int),
    ]


def run_source():
    pair = get(HERE / "PAIR.json")
    b = pair["build"]
    with TemporaryDirectory(dir="/dev/shm") as td:
        so = Path(td) / "pops.so"
        r = subprocess.run([
            "cc", "-DW34_HOSTED", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
            "-shared", "-fPIC", "-Wl,-z,defs", str(FW / "pops.c"), "-o", str(so),
        ], capture_output=True, text=True)
        need(r.returncode == 0, "Hosted pops.c build failed: " + r.stderr)
        lib = ctypes.CDLL(str(so))
        lib.w34_hosted_primary_pop.argtypes = [ctypes.POINTER(HostedEnv)]
        lib.w34_hosted_primary_pop.restype = ctypes.c_int32
        lib.w34_hosted_secondary_pop.argtypes = [ctypes.POINTER(HostedEnv), ctypes.c_uint32]
        lib.w34_hosted_secondary_pop.restype = ctypes.c_int32

        pri_buf = (ctypes.c_int16 * 8)(100, 200, 300, -17, 4095, 0, 77, 88)
        sec_buf = (ctypes.c_int16 * 0x4000)()
        sec_buf[0] = 511
        sec_buf[0x3FFF] = 16383

        env = HostedEnv()
        env.hart = 2
        env.lock_id = 0x13
        env.pri_head = 6
        env.pri_tail = 1
        env.pri_limit = 8
        env.pri_table = pri_buf
        env.sec_head = 0x3FFF
        env.sec_tail = 1
        env.sec_table = sec_buf
        env.has_stats = 1

        # Primary pop normal + wraparound + empty
        v1 = lib.w34_hosted_primary_pop(ctypes.byref(env))
        need(v1 == 77 and env.pri_head == 7 and env.pri_pop_total == 1 and env.pri_stats_pop == 1, "Hosted pri pop 1 failed")
        need(env.lock_acquire_addr == 0x1EC031CC and env.lock_acquire_val == 0x0240
             and env.lock_poll_addr == 0x1EC0304C and env.lock_release_addr == 0x1EC0324C
             and env.lock_release_val == 0x0200, "Hosted spinlock MMIO mismatch")
        v2 = lib.w34_hosted_primary_pop(ctypes.byref(env))
        need(v2 == 88 and env.pri_head == 0 and env.pri_pop_total == 2, "Hosted pri wrap failed")
        v3 = lib.w34_hosted_primary_pop(ctypes.byref(env))
        need(v3 == -1 and env.pri_head == 0 and env.pri_stats_empty == 1, "Hosted pri empty failed")

        # Secondary pop wraparound 0x3fff -> 0, then empty
        s1 = lib.w34_hosted_secondary_pop(ctypes.byref(env), env.sec_head)
        need(s1 == 16383 and env.sec_head == 0 and env.sec_pop_total == 1 and env.sec_stats_pop == 1, "Hosted sec wrap failed")
        s2 = lib.w34_hosted_secondary_pop(ctypes.byref(env), env.sec_head)
        need(s2 == -1 and env.sec_head == 0 and env.sec_stats_empty == 1, "Hosted sec empty failed")

    ims = pp.views()
    diff_bytes = sum(x != y for x, y in zip(ims["parent"][0], ims["child"][0], strict=True))
    need(diff_bytes == b["different_code_bytes"], "W34 CODE diff mismatch")

    return {
        "schema": "w34-source/v1",
        "pair": sha(HERE / "PAIR.json"),
        "candidate_elf": b["elf"],
        "reference_elf": b["reference_elf"],
        "different_code_bytes": diff_bytes,
        "hosted_c_verified": True,
        "tx7_preserved_hooks": b["tx7_preserved_hooks"],
        "physical": False,
    }


def make_rv32_vm(code_bytes, *, hart=0, pri_limit=16, pri_head=0, pri_tail=4, sec_head=0, sec_tail=4, with_stats=True):
    uc = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    uc.mem_map(BASE, 0x200000)
    uc.mem_write(BASE, code_bytes)
    uc.mem_map(0x3E900000, 0x20000)   # SRAM + ring tables
    uc.mem_map(0x1EC00000, 0x20000)   # NPU MMIO + spinlocks

    pri_table = 0x3E908000
    sec_table = 0x3E910000
    stats_ptr = 0x3E907000 if with_stats else 0

    # Initialize lock IDs (matching FUN_ram_84004ccc)
    uc.mem_write(0x3E901B9C, struct.pack("<II", 0x1C, 0))  # secondary pop lock
    uc.mem_write(0x3E901BA8, struct.pack("<II", 0x1D, 0))  # secondary put lock
    uc.mem_write(0x3E901BB8, struct.pack("<II", 0x13, 0))  # primary pop lock
    uc.mem_write(0x3E901BC4, struct.pack("<II", 0x14, 0))  # primary put lock

    # Initialize ring descriptors
    uc.mem_write(GP_VAL - 0x7E8, struct.pack("<I", pri_limit))
    uc.mem_write(GP_VAL + 0x7DC, struct.pack("<I", pri_table))
    uc.mem_write(GP_VAL + 0x7E0, struct.pack("<I", sec_table))
    uc.mem_write(GP_VAL + 0x7EC, struct.pack("<H", pri_tail))
    uc.mem_write(GP_VAL + 0x7D8, struct.pack("<H", sec_tail))
    uc.mem_write(0x3E901BB4, struct.pack("<H", pri_head))
    uc.mem_write(0x3E901BA4, struct.pack("<H", sec_head))
    uc.mem_write(0x3E901F08, struct.pack("<I", stats_ptr))

    # Populate ring tables with deterministic distinct IDs
    for i in range(max(pri_limit, 32)):
        val = (0x100 + i) if (i % 5 != 3) else (-320 + i)
        uc.mem_write(pri_table + 2 * i, struct.pack("<h", val))
    for i in (0, 1, 2, 3, 4, 0x3FFE, 0x3FFF):
        uc.mem_write(sec_table + 2 * i, struct.pack("<h", (0x200 + (i & 0xFF)) if i != 0x3FFF else 0x3FFF))

    uc.reg_write(UC_RISCV_REG_GP, GP_VAL)
    uc.reg_write(UC_RISCV_REG_MHARTID, hart)

    # Model NPU hardware spinlock acquire: write (hart<<8)|0x40 to 0x1ec03180|off sets granted bit 16 in 0x1ec03000|((hart&3)<<10)|off
    def on_spin_acq(vm, access, addr, size, val, _):
        off = addr & 0x7C
        h = (val >> 8) & 0xFF
        status_addr = 0x1EC03000 | ((h & 3) << 10) | off
        vm.mem_write(status_addr, struct.pack("<I", 0x10000 | (val & 0xFFFF)))
    uc.hook_add(UC_HOOK_MEM_WRITE, on_spin_acq, begin=0x1EC03180, end=0x1EC031FF)
    return uc, pri_table, sec_table, stats_ptr


def call_rv32(uc, entry, arg0=0, *, watch_pcs=()):
    sp_init = 0x84021E00
    uc.reg_write(UC_RISCV_REG_SP, sp_init)
    uc.reg_write(UC_RISCV_REG_RA, STOP_RA)
    uc.reg_write(UC_RISCV_REG_A0, arg0)
    uc.reg_write(UC_RISCV_REG_S0, 0x13579BDF)
    uc.reg_write(UC_RISCV_REG_S1, 0x2468ACE0)

    mmio = []
    hits = set()
    hooks = []

    def on_mmio(vm, access, addr, size, val, _, is_w=False):
        mmio.append(("W" if is_w else "R", hex(addr), size, val & 0xFFFFFFFF if is_w else 0))

    hooks.append(uc.hook_add(UC_HOOK_MEM_WRITE, lambda *a: on_mmio(*a, is_w=True), begin=0x1EC03000, end=0x1EC033FF))
    hooks.append(uc.hook_add(UC_HOOK_MEM_READ, lambda *a: on_mmio(*a, is_w=False), begin=0x1EC03000, end=0x1EC033FF))
    for wpc in watch_pcs:
        hooks.append(uc.hook_add(UC_HOOK_CODE, lambda vm, pc, sz, _, p=wpc: hits.add(p), begin=wpc, end=wpc))

    uc.emu_start(entry, STOP_RA, count=1000)
    for hk in hooks:
        uc.hook_del(hk)

    need(uc.reg_read(UC_RISCV_REG_PC) == STOP_RA, f"Did not return to STOP_RA from {hex(entry)}")
    need(uc.reg_read(UC_RISCV_REG_SP) == sp_init, f"SP unbalanced after {hex(entry)}")
    need(uc.reg_read(UC_RISCV_REG_S0) == 0x13579BDF and uc.reg_read(UC_RISCV_REG_S1) == 0x2468ACE0,
         f"Callee-saved clobbered after {hex(entry)}")
    raw_a0 = uc.reg_read(UC_RISCV_REG_A0) & 0xFFFFFFFF
    ret_s32 = raw_a0 - 0x100000000 if raw_a0 & 0x80000000 else raw_a0
    return ret_s32, mmio, sorted(hits)


def snapshot_ring_state(uc, stats_ptr):
    st = {
        "pri_head": struct.unpack("<H", bytes(uc.mem_read(0x3E901BB4, 2)))[0],
        "pri_tail": struct.unpack("<H", bytes(uc.mem_read(GP_VAL + 0x7EC, 2)))[0],
        "pri_pop_total": struct.unpack("<I", bytes(uc.mem_read(GP_VAL + 0x7F0, 4)))[0],
        "pri_put_total": struct.unpack("<I", bytes(uc.mem_read(0x3E901BB0, 4)))[0],
        "sec_head": struct.unpack("<H", bytes(uc.mem_read(0x3E901BA4, 2)))[0],
        "sec_tail": struct.unpack("<H", bytes(uc.mem_read(GP_VAL + 0x7D8, 2)))[0],
        "sec_pop_total": struct.unpack("<I", bytes(uc.mem_read(GP_VAL + 0x7E8, 4)))[0],
        "sec_put_total": struct.unpack("<I", bytes(uc.mem_read(GP_VAL + 0x7E4, 4)))[0],
    }
    if stats_ptr:
        st["stats"] = {
            "sec_put_0x18": struct.unpack("<I", bytes(uc.mem_read(stats_ptr + 0x18, 4)))[0],
            "sec_pop_0x1c": struct.unpack("<I", bytes(uc.mem_read(stats_ptr + 0x1C, 4)))[0],
            "sec_empty_0x20": struct.unpack("<I", bytes(uc.mem_read(stats_ptr + 0x20, 4)))[0],
            "pri_put_0x4c": struct.unpack("<I", bytes(uc.mem_read(stats_ptr + 0x4C, 4)))[0],
            "pri_pop_0x50": struct.unpack("<I", bytes(uc.mem_read(stats_ptr + 0x50, 4)))[0],
            "pri_empty_0x54": struct.unpack("<I", bytes(uc.mem_read(stats_ptr + 0x54, 4)))[0],
        }
    return st


def run_cases():
    ims = pp.views()
    sy = get(HERE / "PAIR.json")["build"]["symbols"]
    pri_c = sy["w34_primary_pop_c"]["pc"]
    sec_c = sy["w34_secondary_pop_c"]["pc"]
    tx7_h1 = 0x84080AD4
    tx7_h2 = 0x840D6230

    cases = [
        ("pri_normal_hart0", PRI_POP, dict(hart=0, pri_limit=16, pri_head=0, pri_tail=4, with_stats=True), 5),
        ("pri_wrap_hart3_signext", PRI_POP, dict(hart=3, pri_limit=8, pri_head=2, pri_tail=1, with_stats=True), 8),
        ("pri_null_stats_hart7", PRI_POP, dict(hart=7, pri_limit=8, pri_head=6, pri_tail=0, with_stats=False), 3),
        ("sec_normal_tx7_preserved", SEC_POP, dict(hart=1, sec_head=0, sec_tail=3, with_stats=True), 4),
        ("sec_wrap_0x4000", SEC_POP, dict(hart=5, sec_head=0x3FFE, sec_tail=1, with_stats=True), 4),
        ("sec_null_stats", SEC_POP, dict(hart=2, sec_head=0x3FFF, sec_tail=1, with_stats=False), 2),
    ]

    case_rows = []
    for name, entry, cfg, n_calls in cases:
        p_vm, _, _, p_st = make_rv32_vm(ims["parent"][0], **cfg)
        c_vm, _, _, c_st = make_rv32_vm(ims["child"][0], **cfg)
        watch = (pri_c,) if entry == PRI_POP else (sec_c, tx7_h1, tx7_h2)
        rets = []
        child_hits_all = set()
        for step in range(n_calls):
            pr, pm, _ = call_rv32(p_vm, entry)
            cr, cm, ch = call_rv32(c_vm, entry, watch_pcs=watch)
            need(pr == cr, f"{name} step {step}: ret mismatch parent={pr} child={cr}")
            need(pm == cm, f"{name} step {step}: spinlock MMIO mismatch parent={pm} child={cm}")
            need(snapshot_ring_state(p_vm, p_st) == snapshot_ring_state(c_vm, c_st),
                 f"{name} step {step}: ring state diverged")
            rets.append(cr)
            child_hits_all.update(ch)
        if entry == PRI_POP:
            need(pri_c in child_hits_all, f"{name}: W34 primary C function not executed")
        else:
            need({sec_c, tx7_h1, tx7_h2}.issubset(child_hits_all),
                 f"{name}: missing W34 secondary C or TX7 preserved hook execution: {[hex(x) for x in child_hits_all]}")
        case_rows.append({
            "name": name,
            "entry": hex(entry),
            "calls": n_calls,
            "returns": rets,
            "child_hits": [hex(x) for x in sorted(child_hits_all)],
            "final_state": snapshot_ring_state(c_vm, c_st),
            "matches_parent_bit_for_bit": True,
        })

    # Serialized W25 primary put <-> W34 primary pop AND W27 secondary put <-> W34 secondary pop round-trips!
    roundtrips = {}
    for label, put_pc, pop_pc, c_put, c_pop, ids in (
        ("primary_w25_put_w34_pop", PRI_PUT, PRI_POP, 0x84058C18, pri_c, [42, 1024, 2047, 7, 999]),
        ("secondary_w27_put_w34_pop", SEC_PUT, SEC_POP, 0x8405981C, sec_c, [111, 222, 333, 444, 555]),
    ):
        p_vm, _, _, p_st = make_rv32_vm(ims["parent"][0], hart=4, pri_limit=16, pri_head=0, pri_tail=1, sec_head=0, sec_tail=1)
        c_vm, _, _, c_st = make_rv32_vm(ims["child"][0], hart=4, pri_limit=16, pri_head=0, pri_tail=1, sec_head=0, sec_tail=1)
        # Install persistent watch hooks before first TCG translation on child VM
        put_hits = set()
        pop_hits = set()
        c_vm.hook_add(UC_HOOK_CODE, lambda vm, pc, sz, _: put_hits.add(pc), begin=c_put, end=c_put)
        c_vm.hook_add(UC_HOOK_CODE, lambda vm, pc, sz, _: pop_hits.add(pc), begin=c_pop, end=c_pop)
        # First confirm empty pop returns -1
        pr0, _, _ = call_rv32(p_vm, pop_pc)
        cr0, _, _ = call_rv32(c_vm, pop_pc)
        need(pr0 == cr0 == -1, f"{label}: initial empty pop != -1")
        # Push all IDs through W25/W27 compiled C puts
        for x in ids:
            call_rv32(p_vm, put_pc, x)
            call_rv32(c_vm, put_pc, x)
            need(snapshot_ring_state(p_vm, p_st) == snapshot_ring_state(c_vm, c_st), f"{label}: put diverged")
        need(c_put in put_hits, f"{label}: compiled put C entry {hex(c_put)} not hit")
        # Pop all IDs back through W34 compiled C pops!
        popped = []
        for _ in range(len(ids) + 1):
            pr, _, _ = call_rv32(p_vm, pop_pc)
            cr, _, _ = call_rv32(c_vm, pop_pc)
            need(pr == cr, f"{label}: pop diverged parent={pr} child={cr}")
            need(snapshot_ring_state(p_vm, p_st) == snapshot_ring_state(c_vm, c_st), f"{label}: post-pop diverged")
            popped.append(cr)
        need(c_pop in pop_hits, f"{label}: compiled pop C entry {hex(c_pop)} not hit")
        # Ring empty predicate is (head+1)%limit == tail: initial head=0, tail=1 has table[0] occupied
        # and pushes land at slots 1..len(ids), so len(ids) pops return [slot0, ids[0], ..., ids[-2]] then -1!
        need(len(popped) == len(ids) + 1 and popped[1:-1] == ids[:-1] and popped[-1] == -1,
             f"{label}: unexpected FIFO order {popped}")
        # Push one more item to drain ids[-1] and verify full FIFO continuity
        call_rv32(p_vm, put_pc, 777)
        call_rv32(c_vm, put_pc, 777)
        pr_last, _, _ = call_rv32(p_vm, pop_pc)
        cr_last, _, _ = call_rv32(c_vm, pop_pc)
        need(pr_last == cr_last == ids[-1], f"{label}: trailing item mismatch {cr_last} != {ids[-1]}")
        # One more pop must be empty (-1)
        pr_end, _, _ = call_rv32(p_vm, pop_pc)
        cr_end, _, _ = call_rv32(c_vm, pop_pc)
        need(pr_end == cr_end == -1, f"{label}: final empty pop != -1")
        roundtrips[label] = {
            "put_c_pc": hex(c_put),
            "pop_c_pc": hex(c_pop),
            "pushed_ids": ids,
            "popped_sequence": popped + [cr_last],
            "final_empty_return": cr_end,
            "matches_parent_bit_for_bit": True,
        }

    return {
        "schema": "w34-pop-cases/v1",
        "pair": sha(HERE / "PAIR.json"),
        "isolated_cases": case_rows,
        "serialized_c_put_pop_roundtrips": roundtrips,
        "physical": False,
    }


def run_outer_and_cold():
    """Verify all 29 W24 runtime outer RX service cases execute W34 w34_primary_pop_c AND full paired AArch64+RV32 cold session matches W32."""
    import outer_run
    import outer_pair
    import session_run as sr
    import provider_run as old
    import pci_prefix as pci
    import scalar_trace as scalars
    from consumers import Observations
    from coordinator import Coordinator
    from provider_session import Bus, Audit
    from test_bootstrap_v2_composition import STATE, native
    from types import SimpleNamespace

    w34_sy = get(HERE / "PAIR.json")["build"]["symbols"]
    pri_pc = w34_sy["w34_primary_pop_c"]["pc"]
    pri_hi = pri_pc + w34_sy["w34_primary_pop_c"]["bytes"]
    sec_pc = w34_sy["w34_secondary_pop_c"]["pc"]
    ims = pp.views()
    w24_body_size = get(W24 / "PAIR.json")["build"]["sections"][".outer_text"]["bytes"]
    f = outer_run.f
    ins = outer_run.ins
    n = outer_run.n
    PUBLIC, DISPATCH, BODY = outer_pair.PUBLIC, outer_pair.DISPATCH, outer_pair.BODY

    # 1. All 29 W24 runtime outer RX service cases: differential W32 (parent) vs W34 (child)
    class W34OuterRuntime(outer_run.Runtime):
        def __init__(self, image, is_w34, case, initial, body_size):
            super().__init__(image, True, case, initial, body_size)
            self.is_w34 = is_w34
            self.csr_resume_pc = None
            self.csr_resume_rd = None
            self.w34_pri_pop_calls = 0

        def code(self, vm, pc, size, _):
            if not self.is_w34:
                return super().code(vm, pc, size, _)
            self.pc = pc
            incoming, self.previous = self.previous, None
            if self.csr_resume:
                ins.need(pc == self.csr_resume_pc and self.reg(self.csr_resume_rd) == f.HART,
                         "Wrong modeled mhartid read in w34_primary_pop_c")
                self.csr_resume = False
            if pc == ins.CALLER + 8:
                ins.need(self.outer_call and self.active is None, "Unexpected public continuation")
                self.returned_from(incoming, self.lo, self.hi, self.outer_call, self.saved, "outer")
                self.result = self.reg(10)
                self.emit("outer-return", self.result)
                vm.emu_stop()
                return
            if ins.CALLER <= pc < ins.CALLER + 8:
                ins.need(pc == ins.CALLER + 4 * self.caller_steps and size == 4 and self.outer_call is None,
                         "Wrong ordinary caller")
                self.caller_steps += 1
                src = self.caller[pc - ins.CALLER : pc - ins.CALLER + size]
                role = "caller"
            else:
                src = self.parent[pc - BASE : pc - BASE + size]
                ins.need(len(src) == size and size in (2, 4), "Not an instruction in the loader publication")
                if self.outer_call is None:
                    ins.need(pc == PUBLIC and self.caller_steps == 2, "Caller did not enter public RX")
                    self.outer_call = self.link_from(incoming, PUBLIC)
                    self.flow.append(pc)
                    self.emit("outer-entry", self.reg(10), self.reg(11))
                if pc == DISPATCH or pc == BODY:
                    ins.need(incoming is not None and incoming.rd == 0 and incoming.target == pc
                             and self.reg(1) == self.outer_call.fallthrough,
                             "Wrong selector route or outer return address")
                    self.flow.append(pc)
                if self.active and pc == self.active[3].fallthrough:
                    name, lo, hi, link, saved = self.active
                    self.returned_from(incoming, lo, hi, link, saved, name)
                    extra = (self.value(self.band_ptr, 1),) if lo == outer_run.FORWARD else ()
                    self.emit("return", name, self.reg(10), *extra)
                    self.active = None
                if pc in outer_run.HELPERS:
                    ins.need(self.active is None, "Unexpected nested helper")
                    name, arity, hi = outer_run.HELPERS[pc]
                    link = self.link_from(incoming, pc)
                    abi = self.abi()
                    ins.need(self.lo <= link.pc < link.fallthrough < self.hi
                             and n.STACK_FLOOR <= abi[0] < f.SP and abi[0] % 16 == 0,
                             "Helper called with an invalid outer link or ABI frame")
                    args = tuple(self.reg(10 + i) for i in range(arity))
                    if pc == outer_run.FORWARD:
                        ptr = args[-1]
                        ins.need(abi[0] <= ptr < f.SP and self.band_ptr in (None, ptr),
                                 "Not the caller-owned band byte")
                        self.band_ptr = ptr
                        args = (*args[:4], "band_out", self.value(ptr, 1))
                    if pc == outer_run.PUBLISH:
                        self.submitted.append(args)
                    lo_bound, hi_bound = (pri_pc, pri_hi) if pc == n.POP else (pc, hi)
                    self.active = (name, lo_bound, hi_bound, link, abi)
                    self.emit("call", name, *args)
                    self.seen_calls.append((name, link.pc, pc, link.fallthrough))
                if pc == pri_pc:
                    self.w34_pri_pop_calls += 1
                if self.active:
                    role, lo, hi, _, _ = self.active
                    in_pop_hook = (role == "pop" and pc == n.POP)
                    ins.need(in_pop_hook or (lo <= pc < hi), f"Execution outside real helper: {role} at {hex(pc)}")
                elif pc == PUBLIC or DISPATCH <= pc < BODY:
                    ins.need(pc in (PUBLIC, DISPATCH, DISPATCH + 4, DISPATCH + 8),
                             "Unsupported route in normal fixture")
                    role = "selector"
                else:
                    ins.need(self.lo <= pc and pc + size <= self.hi, "Outside ordinary outer service")
                    role = "outer"
            self.profile[role, size] += 1
            word = int.from_bytes(src, "little")
            if size == 4 and (word & 0xFFF0707F) == 0xF1402073:
                ins.need(pri_pc <= pc < pri_hi, f"Unexpected mhartid outside w34_primary_pop_c: {hex(pc)}")
                rd = (word >> 7) & 0x1F
                self.emit("model", "mhartid", f.HART)
                vm.reg_write(n.X[rd], f.HART)
                vm.reg_write(n.PC, pc + 4)
                self.csr_resume = True
                self.csr_resume_pc = pc + 4
                self.csr_resume_rd = rd
                return
            if size == 4:
                ins.need(word & 0x7F != 0x73, "Unexpected privileged instruction in service")
                if word & 0x7F == 0x0F:
                    self.emit("barrier", word)
            self.previous = ins.transfer(pc, word, size, self.reg)

    outer_cases = {}
    total_w34_outer_pops = 0
    oracle_verified_count = 0
    for cname, case in outer_run.scenes().items():
        initial = outer_run.setup(case)
        a = W34OuterRuntime(ims["parent"][0], False, case, initial, w24_body_size).run()
        b = W34OuterRuntime(ims["child"][0], True, case, initial, w24_body_size).run()
        need(not a.error and not b.error, f"{cname}: CPU did not return: {(a.error, b.error)}")
        need(a.flow == b.flow == [PUBLIC, DISPATCH, BODY], f"{cname}: unexpected W24 selector flow")
        left = [e for e, _ in a.events]
        right = [e for e, _ in b.events]
        need(left == right and a.final == b.final and a.result == b.result,
             f"{cname}: W34 outer RX diverged from W32: {n.event_delta(a.events, b.events)}")
        s = case.fixture
        limit = min(case.budget, 128) if case.budget else 1 << 32
        accepted = min(limit, s.ready, s.free)
        refused = int(s.free == accepted < min(limit, s.ready))
        consumed = accepted + refused
        need(b.w34_pri_pop_calls == consumed,
             f"{cname}: expected {consumed} w34_primary_pop_c calls, got {b.w34_pri_pop_calls}")
        if cname in f.SCENES:
            writes, state = f.oracle(s, initial)
            need([e for e in right if e[0] not in ("r", "barrier")] == writes and b.final == state,
                 f"{cname}: W34 diverged from independent whole-memory oracle")
            oracle_verified_count += 1
        total_w34_outer_pops += b.w34_pri_pop_calls
        outer_cases[cname] = {
            "w34_primary_pop_c_calls": b.w34_pri_pop_calls,
            "returned": b.result,
            "event_count": len(right),
            "ordered_events_sha256": n.hash_events(right),
            "matches_w32_exact_events_and_memory": True,
            "independent_oracle_verified": cname in f.SCENES,
        }
    need(len(outer_cases) == 29 and oracle_verified_count == 15 and total_w34_outer_pops > 0,
         "Unexpected W24 outer RX service coverage")

    # 2. Full paired AArch64 PCI + 8-hart RV32 cold session regression on W34 vs W32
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
    wrap29 = get(W32 / "../2026-12-05-npu-bootstrap-delivery/PAIR.json")["build"]["symbols"]
    w32_sess = get(W32 / "SESSION.json")
    code, data = ims["child"]

    with TemporaryDirectory(dir="/tmp") as t:
        elfs, hooks, _ = cp.c._dma.make(Path(t), mods)
        parts, ranges = pci.symbols(elfs, mods)
        pool = list(struct.iter_unpack("<II", data[0x6300:0x6330]))
        identity = struct.unpack_from("<Q", data, 0x63A0)[0]
        h, _ = rb.observers(ROOT, parent_imp, test_imp, pool[-1][0])
        pre = leg.co.initial_copy(h.cpu, parent_imp.image, SimpleNamespace(code=code, data=data))

        txc_fn = get(W32 / "PAIR.json")["build"]["symbols"]["w32_store_txcheck"]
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

        w34_cold_hits = {"w34_primary_pop_c": 0, "w34_secondary_pop_c": 0}
        with stage.hooks(h.cpu) as add:
            obs = W32Trace(h, code, "child", add, wrap29)
            m = Observations(h, "child", add, STATE + 20, STATE)
            add(UC_HOOK_CODE, lambda *_: w34_cold_hits.__setitem__("w34_primary_pop_c", w34_cold_hits["w34_primary_pop_c"] + 1), begin=pri_pc, end=pri_pc)
            add(UC_HOOK_CODE, lambda *_: w34_cold_hits.__setitem__("w34_secondary_pop_c", w34_cold_hits["w34_secondary_pop_c"] + 1), begin=sec_pc, end=sec_pc)
            h.check_hooks()
            h.hart = 0
            h.cpu.context_restore(h.fresh)
            need(h.reset() == pp.prev.prev.DELAY, "W34 reset did not reach delay")
            tr = scalars.Trace(h, code, "child", obs, add, sy30)
            peer = Bus(h, binding, obs, pool[-1][0], m, "together", identity, native.ADM)
            peer.coordinator = Coordinator(h, add, m, old.base.cold.old_boot.prev.prior)
            host = pci.execute(elfs, hooks, mods, parts, ranges, peer, data, cp, pa, extra=Audit)
            need(peer.session_return == w32_sess["public_return"], "W34 public_return diverged from W32")
            actual = m.result()
            terminal = {str(i): ctx.reg_read(old.obs.PC) for i, ctx in h.contexts.items()}

    # Cold startup uses W22 w22_pop directly (not 0x84004c16); verify cold session matches W32 bit-for-bit.
    need(w34_cold_hits["w34_primary_pop_c"] == 0 and w34_cold_hits["w34_secondary_pop_c"] == 0,
         f"Unexpected cold path hit on runtime pop: {w34_cold_hits}")
    need(peer.coordinator.proof["descriptor_hash"] == w32_sess["rx"]["descriptor_hash"]
         and peer.coordinator.proof["l2_hash"] == w32_sess["rx"]["l2_hash"]
         and peer.coordinator.proof["ids"] == 2048, "W34 cold RX descriptor init diverged from W32")
    need(actual["clear"]["after"] == w32_sess["clear"]["after"]
         and actual["clear"]["sequence"] == w32_sess["clear"]["sequence"], "W34 txcheck clear diverged from W32")
    need(terminal == w32_sess["terminal"] and m.snap() == {"epoch": 1, "mask": 255}, "W34 parking diverged")

    return {
        "schema": "w34-outer-and-session/v1",
        "pair": sha(HERE / "PAIR.json"),
        "previous_w32_session": sha(W32 / "SESSION.json"),
        "w24_outer_rx_service": {
            "case_count": len(outer_cases),
            "independent_oracle_cases": oracle_verified_count,
            "total_w34_primary_pop_c_calls": total_w34_outer_pops,
            "exact_ordered_event_and_memory_match": True,
            "cases": outer_cases,
        },
        "paired_cold_session": {
            "cold_path_runtime_pop_calls": w34_cold_hits,
            "note": "Cold startup RX init invokes W22 compiled w22_pop directly; W24 runtime outer RX service invokes 0x84004c16 -> w34_primary_pop_c.",
            "rx": {
                "clear_words": peer.coordinator.proof["clear_words"],
                "ids": peer.coordinator.proof["ids"],
                "descriptor_events": peer.coordinator.proof["descriptor_events"],
                "descriptor_hash": peer.coordinator.proof["descriptor_hash"],
                "l2_hash": peer.coordinator.proof["l2_hash"],
                "matches_w32": True,
            },
            "clear_matches_w32": True,
            "public_return": peer.session_return,
            "terminal_mask": m.snap(),
        },
        "physical": False,
    }


def run_ordering():
    old = get(W32 / "ORDERING.json")
    pc, hook = old["entry"], old["hook"]
    fence = bytes.fromhex("0f00f00f")
    body = bytes.fromhex("a247") + fence + bytes.fromhex("1cc0") + fence + pp.cold.image.jal(pc + 12, hook + 4, 0)
    ims = pp.views()
    w32_pair = get(W32 / "PAIR.json")
    out = {}
    for side, (code, data) in ims.items():
        def at(a, n):
            return code[a - BASE : a - BASE + n]
        need(at(pc, 16) == body and at(hook, 4) == pp.cold.image.jal(hook, pc, 0), f"{side}: RX ordering changed")
        kept = {}
        if side != "selected":
            for gen, secs in old["cohorts"]["child"]["prior_sections"].items():
                kept[gen] = {}
                gen_pair = get(HERE.with_name(gen) / "PAIR.json")["build"]["sections"]
                for sname, expected_sha in secs.items():
                    sinfo = gen_pair[sname]
                    h = digest(at(sinfo["pc"], sinfo["bytes"]))
                    need(h == expected_sha, f"{side}: changed inherited {gen}:{sname}")
                    kept[gen][sname] = h
            kept[W32.name] = {}
            for sname, sinfo in w32_pair["build"]["sections"].items():
                h = digest(at(sinfo["pc"], sinfo["bytes"]))
                need(h == sinfo["sha256"], f"{side}: changed inherited W32:{sname}")
                kept[W32.name][sname] = h
        out[side] = {
            "code": digest(code),
            "runtime_data": digest(data),
            "ordered_body": digest(body),
            "prior_sections": kept,
        }
    return {
        "schema": "w34-ordering/v1",
        "pair": sha(HERE / "PAIR.json"),
        "previous": sha(W32 / "ORDERING.json"),
        "entry": pc,
        "hook": hook,
        "cohorts": out,
        "physical": False,
    }


def run_linked():
    """Run live REA 7.0.0 / Ghidra 12.2 headless analysis on W34 compiled RV32 island symbols."""
    pair = get(HERE / "PAIR.json")
    b = pair["build"]
    elf = CACHE / "pops.elf"
    need(elf.is_file() and sha(elf) == b["elf"], "Missing or mismatched W34 pops.elf")
    target_syms = ["w34_secondary_route", "w34_primary_pop_c", "w34_secondary_pop_c"]
    out_syms = {}
    with TemporaryDirectory(prefix="rea-w34-") as td:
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
            if name == "w34_primary_pop_c":
                need(any("csrr" in line for line in asm) and any("lh " in line for line in asm),
                     f"Missing csrr/lh in w34_primary_pop_c: {asm[:12]}")
            elif name == "w34_secondary_pop_c":
                need(any("lh " in line for line in asm) and any("sh " in line for line in asm),
                     f"Missing lh/sh in w34_secondary_pop_c: {asm[:12]}")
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
        "schema": "w34-linked-ghidra/v1",
        "pair": sha(HERE / "PAIR.json"),
        "elf": b["elf"],
        "tool": "rea-7.0.0/ghidra-12.2",
        "symbols": out_syms,
        "physical": False,
    }


def write_report():
    pair = get(HERE / "PAIR.json")
    cases = get(HERE / "POP_CASES.json")
    linked = get(HERE / "LINKED.json")
    sess = get(HERE / "SESSION.json")
    b = pair["build"]
    lines = [
        "# W34: Source-Reconstructed Runtime Primary & Secondary RX ID Pops",
        "",
        "- **Date:** 2026-12-07",
        "- **Status:** Experimental offline successor to W32 (`production_selected: false`, `physical: false`). Shipping TX7 (`fcc181b2`) is unchanged.",
        f"- **Parent W32 CODE SHA-256:** `{b['parent_code']}`",
        f"- **Candidate W34 CODE SHA-256:** `{b['code']}` (`{b['different_code_bytes']}` changed bytes vs W32)",
        f"- **Island reservation:** `0x8405e000..0x8405e800` (unreserved zero island in W32; `.pop_routes` + `.pop_text` occupy `{b['sections']['.pop_routes']['bytes'] + b['sections']['.pop_text']['bytes']}` bytes).",
        "",
        "## What W34 Source-Reconstructs",
        "",
        "Both remaining native RX ID ring pop routines in `firmware/npu/runtime-pops/` (`pops.c`, `hooks.S`, `pops.ld`), completing full freestanding C put+pop ownership across both primary (`W25`+`W34`) and secondary (`W27`+`W34`) RX ID rings:",
        "",
        "| Routine | Native Entry | Hook Site | TX7 Hooks Preserved | C Implementation | Ring Lock |",
        "|---|---|---|---|---|---|",
        f"| Primary RX ID pop | `0x84004c16` | `0x84004c16` (4 B) | None in stock | `w34_primary_pop_c` (`{hex(b['symbols']['w34_primary_pop_c']['pc'])}`, `{b['symbols']['w34_primary_pop_c']['bytes']}` B) | HW spinlock `0x13` (`0x1ec03000/180/200`) |",
        f"| Secondary RX ID pop | `0x84004d80` | `0x84004d9a` (4 B) | Both `0x84004d80` (6 B) & `0x84004d92` (4 B) untouched | `w34_secondary_pop_c` (`{hex(b['symbols']['w34_secondary_pop_c']['pc'])}`, `{b['symbols']['w34_secondary_pop_c']['bytes']}` B) | Native lock `0x1c` (`0x3e901b9c`) via `0x840064b4`/`0x8400651c` |",
        "",
        "## Offline Verification Summary",
        "",
        "- **Hosted C (`SOURCE.json`):** `pops.c -DW34_HOSTED` verified normal pop, wraparound (`limit` & `0x4000`), empty `-1`, stats counters, and hardware spinlock MMIO registers.",
        f"- **Checked Linux Loader (`PAIR.json`):** Accepted candidate & repeat; refused all 5 malformed pairings pre-copy; refused shipping selection; rejected all {len(b['redigested_refusals'])} structural bit-flip controls.",
        f"- **Isolated RV32 CPU & Put/Pop Round-Trips (`POP_CASES.json`):** All {len(cases['isolated_cases'])} primary/secondary multi-hart, wraparound, sign-extension, empty, and null-stats cases + both serialized W25/W27 C-put <-> W34 C-pop FIFO round-trips matched W32 bit-for-bit (including exact spinlock MMIO trace and execution through both preserved TX7 hooks in `0x84004d80`).",
        f"- **REA 7.0.0 / Ghidra 12.2 Linked ELF Analysis (`LINKED.json`):** Independently decompiled and verified all {len(linked['symbols'])} compiled island symbols in `pops.elf`.",
        f"- **W24 Runtime Outer RX Service Differential (`SESSION.json`):** Across all **{sess['w24_outer_rx_service']['case_count']}** runtime outer RX service scenes (including **{sess['w24_outer_rx_service']['independent_oracle_cases']}** independent whole-memory oracle checks), `w24_rx_service` invoked `0x84004c16` -> `w34_primary_pop_c` **{sess['w24_outer_rx_service']['total_w34_primary_pop_c_calls']}** times, matching W32's exact ordered external read/write/call/return event stream and complete final memory bit-for-bit.",
        f"- **Full Paired AArch64 PCI + 8-Hart RV32 Cold Session Regression (`SESSION.json`):** Cold startup RX descriptor initialization (`w22_pop` -> 2,048 IDs, 8,192 descriptors, 65,536 L2 clear words), 28,672 halfword `txcheck` clear, `epoch=1/mask=0xff` 8-hart park, and `airoha_npu_wlan_init_session` return (`0`) all matched W32 identically.",
        "",
        "## Honest Boundary",
        "",
        "Offline CPU-side emulation with modeled kernel services only (`physical: false`, `production_selected: false`).",
        "",
    ]
    (HERE / "REPORT.md").write_text("\n".join(lines))
    print("W34 REPORT.md written")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=("source", "cases", "ordering", "linked", "session", "report", "all"))
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    mapping = [
        ("source", "SOURCE.json", run_source),
        ("cases", "POP_CASES.json", run_cases),
        ("ordering", "ORDERING.json", run_ordering),
        ("linked", "LINKED.json", run_linked),
        ("session", "SESSION.json", run_outer_and_cold),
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
            print(f"W34 {name} OK", flush=True)
    if a.action in ("report", "all"):
        write_report()


if __name__ == "__main__":
    main()
