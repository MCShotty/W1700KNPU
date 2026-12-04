"""Differential, standalone RV32 qualification of the ordinary w23_rx_service.

Both runs execute the same immutable W22 helpers. Only the read-only mhartid
instruction input is modeled. No host writes to guest data after setup.
"""

import argparse
from collections import Counter
import json
from pathlib import Path

from unicorn import (Uc, UcError, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_PROT_READ,
                     UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE, UC_HOOK_MEM_READ,
                     UC_HOOK_MEM_WRITE, UC_MEM_READ)
from unicorn import riscv_const as rv

from native_fixture import (GP, HART, REGIONS, REGISTER_ACCESSES, REGISTER_REGIONS,
                            SCENES, SP, STACK, STACK_BYTES, fixture, oracle, region_at)
from native_image import (BASE, CALLER, PARENT_SHA, U32, VMA, Failure, build_native,
                          caller_bytes, digest, load_parent, need, pages, transfer)

RX = 0x84009da4
RX_END = 0x84009fc8
POP, FORWARD, PUBLISH = 0x84004c16, 0x8400f1ea, 0x8400f1b4
HELPERS = {POP: ("pop", 0, 0x84004ccc), FORWARD: ("forward", 5, 0x8400f528),
           PUBLISH: ("publish", 2, FORWARD)}
RX_SITES = {POP: {(0x84009e74, 0x84009e78)}, FORWARD: {(0x84009eb6, 0x84009eba)},
            PUBLISH: {(0x84009f58, 0x84009f5c), (0x84009f9e, 0x84009fa2)}}
X = tuple(getattr(rv, "UC_RISCV_REG_X" + str(i)) for i in range(32))
PC = rv.UC_RISCV_REG_PC
NONVOLATILE = (2, 3, 4, 8, 9, *range(18, 28))  # sp, gp, tp, s0-s11
STACK_FLOOR = SP - 0x1000
STACK_POISON = b"\x6b" * STACK_BYTES
LIMIT = 500_000


def hash_events(events):
    return digest(json.dumps(events, separators=(",", ":")).encode("ascii"))


class Machine:
    def __init__(self, parent, native, scene, initial):
        self.vm = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        self.parent = parent
        self.native = native
        self.entry, self.end = (VMA, VMA + len(native.text)) if native else (RX, RX_END)
        self.scene = scene
        self.caller = caller_bytes(self.entry)
        self.map_bytes(BASE, parent, UC_PROT_READ | UC_PROT_EXEC)
        if native:
            self.map_bytes(VMA, native.load, UC_PROT_READ | UC_PROT_EXEC)
        self.map_bytes(CALLER, self.caller, UC_PROT_READ | UC_PROT_EXEC)
        self.map_bytes(STACK, STACK_POISON, UC_PROT_READ | UC_PROT_WRITE)
        for name, base, _ in REGIONS:
            self.map_bytes(base, initial[name], UC_PROT_READ | UC_PROT_WRITE)
        # Fresh ra is left untouched. The caller and both layers of callees set their own links.
        for i in range(4, 32):
            self.vm.reg_write(X[i], 0x123a0000 + 17 * i)
        for i, value in ((2, SP), (3, GP), (10, scene.ring), (11, scene.budget)):
            self.vm.reg_write(X[i], value)
        self.saved = self.abi()
        self.events = []  # (comparison key, observed PC); PC is retained for counterevidence
        self.links = Counter()
        self.previous = self.outer_call = self.active = None
        self.band_ptr = self.result = self.error = None
        self.csr_resume = False
        self.pc = CALLER
        self.caller_steps = 0

    def map_bytes(self, address, data, perms):
        self.vm.mem_map(address, pages(len(data)), perms)
        self.vm.mem_write(address, data)

    def reg(self, i):
        return self.vm.reg_read(X[i]) & U32

    def abi(self):
        return tuple(self.reg(i) for i in NONVOLATILE)

    def value(self, address, size):
        return int.from_bytes(self.vm.mem_read(address, size), "little")

    def emit(self, *event):
        self.events.append((event, self.pc))

    def link_from(self, incoming, target):
        need(incoming is not None and incoming.rd == 1 and incoming.target == target
             and incoming.fallthrough == self.reg(1), "No executed linking transfer and real ra")
        return incoming

    def returned_from(self, incoming, lo, hi, entry_call, saved, label):
        need(incoming is not None and incoming.ret and lo <= incoming.pc < hi
             and incoming.target == entry_call.fallthrough == self.pc == self.reg(1),
             f"{label} did not execute a return to its real caller")
        need(self.abi() == saved, f"{label} did not preserve sp/gp/tp/s0-s11")
        self.links[label, entry_call.pc, lo, self.pc, incoming.pc] += 1

    def start_helper(self, incoming):
        pc = self.pc
        name, arity, end = HELPERS[pc]
        link = self.link_from(incoming, pc)
        need(self.entry <= link.pc < link.fallthrough < self.end,
             "Helper link does not belong to the measured outer code")
        if not self.native:
            need((link.pc, link.fallthrough) in RX_SITES[pc], "Unexpected original 9da4 call site")
        saved = self.abi()
        need(STACK_FLOOR <= saved[0] <= SP and saved[0] % 16 == 0,
             "Unaligned or out-of-bounds helper frame")
        args = tuple(self.reg(10 + j) for j in range(arity))
        if pc == FORWARD:
            p = args[4]
            need(saved[0] <= p < SP and (self.band_ptr is None or self.band_ptr == p),
                 "a4 is not the stable, live caller-owned band out byte")
            self.band_ptr = p
            args = args[:4] + ("band_out", self.value(p, 1))
        self.active = (name, pc, end, link, saved)
        self.emit("call", name, *args)

    def finish_helper(self, incoming):
        name, lo, hi, link, saved = self.active
        self.returned_from(incoming, lo, hi, link, saved, name)
        extra = (self.value(self.band_ptr, 1),) if lo == FORWARD else ()
        self.emit("return", name, self.reg(10), *extra)
        self.active = None

    def code(self, vm, pc, size, _):
        self.pc = pc
        incoming, self.previous = self.previous, None
        if self.csr_resume:
            need(pc == POP + 4 and self.reg(12) == HART, "Bad modeled mhartid continuation")
            self.csr_resume = False

        if pc == CALLER + 8:
            need(self.outer_call is not None and self.active is None, "Caller resumed before service return")
            self.returned_from(incoming, self.entry, self.end, self.outer_call, self.saved, "outer")
            self.result = self.reg(10)
            self.emit("outer-return", self.result)
            vm.emu_stop()
            return

        if CALLER <= pc < CALLER + 8:
            need(self.outer_call is None and self.caller_steps < 2 and size == 4
                 and pc == CALLER + self.caller_steps * 4, "Unexpected synthetic caller execution")
            self.caller_steps += 1
            offset = pc - CALLER
            insn = int.from_bytes(self.caller[offset:offset + size], "little")
            self.previous = transfer(pc, insn, size, self.reg)
            return

        if self.outer_call is None:
            need(pc == self.entry and self.caller_steps == 2 and self.abi() == self.saved,
                 "Service was not reached from the synthetic caller")
            self.outer_call = self.link_from(incoming, pc)
            need(self.outer_call.pc == CALLER + 4 and self.outer_call.fallthrough == CALLER + 8,
                 "Bad synthetic caller link")
            self.emit("outer-entry", self.reg(10), self.reg(11))

        if self.active and pc == self.active[3].fallthrough:
            self.finish_helper(incoming)
        if pc in HELPERS:
            need(self.active is None, "Unexpected call inside a measured helper")
            self.start_helper(incoming)
        if self.active:
            _, lo, hi, _, _ = self.active
        else:
            lo, hi = self.entry, self.end
        need(size in (2, 4) and lo <= pc and pc + size <= hi,
             "Out-of-scope execution (no diagnostics, recycle, waits via logger, or upstream entry)")
        backing, origin = (self.native.text, VMA) if lo == VMA else (self.parent, BASE)
        offset = pc - origin
        insn = int.from_bytes(backing[offset:offset + size], "little")
        if pc == POP:
            need(size == 4 and insn == 0xf1402673, "Changed csrrs a2,mhartid,x0 instruction")
            self.emit("model", "mhartid", HART)
            vm.reg_write(X[12], HART)
            vm.reg_write(PC, pc + size)
            self.csr_resume = True
            return
        if size == 4:
            need(insn & 0x7f != 0x73, "Unexpected unmodeled SYSTEM instruction")
            if insn & 0x7f == 0x0f:
                self.emit("barrier", insn)
        self.previous = transfer(pc, insn, size, self.reg)

    def memory(self, _vm, op, a, size, value, _):
        reading = op == UC_MEM_READ
        kind = "r" if reading else "w"
        key = a
        if a < STACK + STACK_BYTES and a + size > STACK:
            sp = self.reg(2)
            need(self.outer_call and STACK_FLOOR <= sp <= a and a + size <= SP,
                 "Access to stack outside declared live scratch")
            if self.active is None:
                return  # outer's owned locals and spills, including its own band init/load
            _, target, _, _, saved = self.active
            boundary = saved[0]
            need(sp <= boundary, "Helper moved sp into the outer's frame")
            if a + size <= boundary:
                return  # this helper's own spills/local storage
            need(target == FORWARD and a == self.band_ptr and size == 1 and a >= boundary,
                 "Helper accessed caller stack outside its one-byte band output")
            key = "band_out"  # retain the ordered cross-frame access, not the numerical address
        else:
            region = region_at(a, size)
            if region and region[0] in REGISTER_REGIONS:
                need((kind, a, size) in REGISTER_ACCESSES, "Unmodeled MMIO/register access")
            if not region:
                immutable = [(BASE, self.parent), (CALLER, self.caller)]
                if self.native:
                    immutable.append((VMA, self.native.load))
                need(reading and any(base <= a and a + size <= base + len(data)
                                     for base, data in immutable), "Unmodeled data access")
                # Any actual data load from immutable CODE/ELF is evidence too, not an exclusion.
        v = self.value(a, size) if reading else value & ((1 << (8 * size)) - 1)
        self.emit(kind, key, size, v)

    def run(self):
        def guarded(callback):
            def hook(vm, *args):
                if self.error is not None:
                    return
                try:
                    callback(vm, *args)
                except (Failure, UcError) as exc:
                    self.error = f"{self.pc:#x}: {exc}"
                    vm.emu_stop()
            return hook

        hcode = self.vm.hook_add(UC_HOOK_CODE, guarded(self.code))
        hmem = self.vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, guarded(self.memory))
        try:
            # Stop only at the verified caller continuation, a fault, or a hard instruction limit.
            self.vm.emu_start(CALLER, 0, count=LIMIT)
        except UcError as exc:
            if self.error is None:
                self.error = f"{self.pc:#x}: {exc}"
        finally:
            self.vm.hook_del(hmem)
            self.vm.hook_del(hcode)
        if self.error is None and (self.result is None or self.vm.reg_read(PC) != CALLER + 8):
            self.error = f"{self.pc:#x}: no verified outer return (including instruction limit)"
        self.final = {name: bytes(self.vm.mem_read(base, size)) for name, base, size in REGIONS}
        return self

    def receipt(self):
        keys = [event for event, _ in self.events]
        return dict(result=self.result, error=self.error, events=len(keys), ordered_sha256=hash_events(keys),
                    final_sha256={name: digest(data) for name, data in self.final.items()},
                    band_ptr=hex(self.band_ptr) if self.band_ptr is not None else None,
                    calls=[dict(helper=name, call_pc=hex(site), callee=hex(target),
                                ra=hex(link), ret_pc=hex(ret), count=n)
                           for (name, site, target, link, ret), n in sorted(self.links.items())])


def event_delta(left, right):
    """Compare complete keys, not hashes. Keep PCs and a bounded trace window on failure."""
    i = 0
    while i < min(len(left), len(right)) and left[i][0] == right[i][0]:
        i += 1
    if i == len(left) == len(right):
        return None
    lo = max(i - 2, 0)

    def window(seq):
        return [dict(event=e, pc=hex(pc) if pc is not None else None) for e, pc in seq[lo:i + 3]]

    return dict(index=i, left_len=len(left), right_len=len(right), window_start=lo,
                left=window(left), right=window(right))


def state_delta(left, right):
    delta = {}
    for name, base, _ in REGIONS:
        a, b = left[name], right[name]
        if a != b:
            i = next((i for i, (k, h) in enumerate(zip(a, b)) if k != h), min(len(a), len(b)))
            delta[name] = dict(address=hex(base + i), left=a[i:i + 8].hex(), right=b[i:i + 8].hex())
    return delta


def compare_case(parent, native, scene):
    need(digest(parent) == PARENT_SHA and native is not None, "Require pinned W22 and compiled proposal")
    initial = fixture(scene)
    prescribed, expected = oracle(scene, initial)
    orig = Machine(parent, None, scene, initial).run()
    prop = Machine(parent, native, scene, initial).run()
    issues = {}

    def check(label, difference):
        if difference:
            issues[label] = difference

    for side, m in (("9da4", orig), ("w23_rx_service", prop)):
        check(side + ":execution", m.error)
        # A second, independent check: none of these schedules can pass by two matching no-ops.
        writes_and_abi = [(e, pc) for e, pc in m.events if e[0] not in ("r", "barrier")]
        check(side + ":store/call oracle (expected, actual)",
              event_delta([(e, None) for e in prescribed], writes_and_abi))
        check(side + ":final-state oracle (expected, actual)", state_delta(expected, m.final))
    check("ordered external effects (9da4, w23_rx_service)", event_delta(orig.events, prop.events))
    check("final external bytes (9da4, w23_rx_service)", state_delta(orig.final, prop.final))
    if orig.result != prop.result:
        issues["outer result"] = [orig.result, prop.result]
    return dict(passed=not issues, schedule=vars(scene), issues=issues,
                reference=orig.receipt(), proposal=prop.receipt())


def run_suite():
    parent, native = load_parent(), build_native()
    rows = {name: compare_case(parent, native, scene) for name, scene in SCENES.items()}
    return dict(passed=all(r["passed"] for r in rows.values()), parent_sha256=PARENT_SHA,
                build=native.facts, modeled_callees=[], modeled_instruction_inputs={"mhartid": HART},
                physical=False, irq_synthesized=False, engine_retirement_observed=False,
                production_integration=False, cases=rows)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--report", type=Path, help="also save the local JSON receipt, including failures")
    args = cli.parse_args()
    result = run_suite()
    text = json.dumps(result, sort_keys=True, indent=2) + "\n"
    if args.report is not None:
        args.report.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
