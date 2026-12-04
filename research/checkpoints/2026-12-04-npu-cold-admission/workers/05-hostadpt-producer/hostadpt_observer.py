#!/usr/bin/env python3
"""Passively tap the existing offline r7 constructor and stages.Start path.

No guest execution is started here. The private adapter supplies the original
constructor and Start factory; wrapper callbacks forward their inputs and return
values unchanged. No device IO, new mappings, register reads via MMIO, or stores
are issued by the observer. See HOSTADPT.md for the integration seam.
"""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import runpy

from hostadpt_report import GATE, REGS, SOC, analyze

WRAPPER_CALL = 0x8400e37a
GATE_ENTRY = 0x84047000
REGMAP = {"regmap_read": "R", "regmap_write": "W", "regmap_update_bits_base": "RMW"}
IRQ_API = {"platform_get_irq", "devm_request_threaded_irq", "enable_irq", "disable_irq"}


def jal_ra_target(pc, word):
    if word & 0xfff != 0xef:
        return None
    imm = ((word >> 31) << 20 | ((word >> 12) & 0xff) << 12 |
           ((word >> 20) & 1) << 11 | ((word >> 21) & 0x3ff) << 1)
    return (pc + imm - ((imm & 0x100000) << 1)) & 0xffffffff


def linked_sample(path):
    """Read the sample extent from an existing local *linked* selected gate ELF."""
    from elftools.elf.elffile import ELFFile

    blob = Path(path).read_bytes()
    elf = ELFFile(BytesIO(blob))
    if not (elf.elfclass == 32 and elf.little_endian and elf["e_machine"] == "EM_RISCV"):
        raise ValueError("not a little-endian RV32 gate ELF")
    syms = elf.get_section_by_name(".symtab")
    if syms is None:
        raise ValueError("no gate symbol table")

    def fn(predicate):
        matches = [s for s in syms.iter_symbols() if predicate(s.name) and
                   s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int)]
        if len(matches) != 1:
            raise ValueError("no unique linked gate function")
        s = matches[0]
        sec = elf.get_section(s["st_shndx"])
        pc, n = s["st_value"], s["st_size"]
        off = pc - sec["sh_addr"]
        if not (sec["sh_flags"] & 4 and 0 <= off < off + n <= sec["sh_size"]):
            raise ValueError("gate symbol not in executable bytes")
        return pc, sec.data()[off:off+n]

    pc, _ = fn(lambda n: n == "w1700k_cold_ring_gate")
    start, body = fn(lambda n: n.split(".")[0] == "sample")
    if pc != GATE_ENTRY or not (start >= GATE_ENTRY and start + len(body) <= 0x100000000):
        raise ValueError("different gate placement")
    return start, body, sha256(blob).hexdigest()


def executable_span(vm, addr, n):
    end = addr + n
    for lo, hi, mode in sorted(vm.mem_regions()):  # hi is inclusive
        if lo <= addr <= hi and mode & 4:
            addr = hi + 1
            if addr >= end:
                return True
    return False


def s32(word):
    word &= 0xffffffff
    return word - 0x100000000 if word & 0x80000000 else word


class Observer:
    def __init__(self, h, w, wire, abi, *, gate_elf=None, request=None,
                 arm_aperture=None, input_receipt=None):
        # abi is stages.l (or the identical constructor.l); REGMAP is a token,
        # not the bus aperture. arm_aperture is optional, already-mapped guest VA.
        self.h, self.w, self.wire, self.abi = h, w, wire, abi
        self.gate_elf, self.request, self.arm_aperture = gate_elf, request, arm_aperture
        self.input_receipt = input_receipt  # caller's existing pinned-run identity, not revalidated here
        self.events, self.hooks, self.patches = [], [], []
        self.coverage = {"rv": "no selected gate ELF supplied",
                         "backing": "no get32/put32 boundary joined yet",
                         "arm_direct": ("no direct guest aperture supplied" if arm_aperture is None
                                        else "direct aperture not attached yet")}
        self.active, self.pending, self.armed_rv = False, None, False
        self.phase = "constructor"

    def emit(self, kind, **data):
        row = dict(seq=len(self.events)+1, kind=kind, phase=self.phase, wire=self.wire.pos, **data)
        self.events.append(row)
        return row

    def location(self, *, call=False):
        u, l = self.h.u, self.abi
        pc = u.reg_read(l.PC)
        caller = u.reg_read(l.A[30]) - 4 if call else pc
        return dict(pc=pc, caller_pc=caller, symbol=self.h.where(caller))

    def patch(self, obj, attr, wrapper):
        old = getattr(obj, attr)
        local = attr in getattr(obj, "__dict__", {})
        setattr(obj, attr, wrapper)
        self.patches.append((obj, attr, old, wrapper, local))

    def wrapped(self, obj, attr):
        current = getattr(obj, attr, None)
        return any(o is obj and n == attr and current is new for o, n, _, new, _ in self.patches)

    def hook(self, vm, kind, cb, begin, end):
        self.hooks.append((vm, vm.hook_add(kind, cb, begin=begin, end=end)))

    def bind_external(self):
        if self.wrapped(self.w, "external"):
            return
        old = self.w.external

        def observe(name, args):
            if not self.active or self.pending is not None or not args:
                return old(name, args)
            is_reg = name in REGMAP and len(args) >= 3 and args[0] == self.abi.REGMAP
            a = SOC + args[1] if is_reg else None
            if a in REGS:
                rw = REGMAP[name]
                if rw == "RMW" and len(args) < 4:
                    return old(name, args)
                mask = args[2] & 0xffffffff if rw == "RMW" else 0xffffffff
                val = (args[3] if rw == "RMW" else args[2]) & 0xffffffff if rw != "R" else None
                e = self.emit("regmap-call", **REGS[a], **self.location(call=True), api=name,
                              direction=rw, width=4, mask=mask, value=val, extras=list(args[4:]))
            elif name == "dma_alloc_attrs" and len(args) >= 5:
                e = self.emit("dma-call", **self.location(call=True), device=args[0], bytes=args[1],
                              dma_out_pointer=args[3], attrs=args[4])
            elif name in IRQ_API:
                e = self.emit("irq-api", **self.location(call=True), api=name, args=list(args))
            else:
                return old(name, args)
            self.pending = (e, [])
            try:
                result = old(name, args)
                handled = result is True  # same reply convention as s4/s8
                x0 = self.h.u.reg_read(self.abi.A[0]) if handled else None
                if e["kind"] == "regmap-call":
                    self.regmap_result(e, self.pending[1], handled, x0)
                elif e["kind"] == "dma-call":
                    self.emit("dma-result", service=e["seq"], ok=handled and bool(x0), cpu=x0)
                else:
                    e.update(handled=handled, result=x0)
                return result
            finally:
                self.pending = None

        self.patch(self.w, "external", observe)

    def regmap_result(self, e, backing, handled, x0):
        rw, requested, mask = e["direction"], e["value"], e["mask"]
        reads = [m["value"] for m in backing if m["direction"] == "R"]
        writes = [m["value"] for m in backing if m["direction"] == "W"]
        rc = s32(x0) if handled else None
        val, basis, no_change = None, "not established", False
        if rc == 0:
            if rw == "W" and (not writes or writes[-1] == requested):
                val = requested
                basis = "accepted regmap write; backing agrees" if writes else "accepted regmap write only"
            elif rw == "R" and len(reads) == 1:
                val, basis = reads[0], "observed backing read within regmap service"
            elif rw == "RMW" and writes:
                val, basis = writes[-1], "observed backing store within masked update"
            elif rw == "RMW" and len(reads) == 1 and (reads[0] & mask) == (requested & mask):
                no_change = True
                basis = "bits already matched; no backing store observed"
        self.emit("regmap-result", **REGS[e["address"]], direction=rw, mask=mask, width=4,
                  service=e["seq"], ok=rc == 0, handled=handled, rc=rc, value=val, requested=requested,
                  backing_seqs=[m["seq"] for m in backing], value_basis=basis, observed_no_change=no_change)

    def queue_hint(self):
        row = getattr(self.w, "active", None)
        return {"queue": row.get("q"), "queue_label": row.get("name")} if isinstance(row, dict) else {}

    def bind_coherent(self):
        mem = getattr(self.w, "mem", None)
        if not callable(getattr(mem, "coherent", None)) or self.wrapped(mem, "coherent"):
            return
        old = mem.coherent

        def coherent(*args, **kwargs):
            result = old(*args, **kwargs)
            size = args[0] if args else kwargs.get("size")
            if (self.active and isinstance(size, int) and size > 0 and
                    isinstance(result, (tuple, list)) and len(result) == 2 and
                    all(isinstance(x, int) for x in result)):
                e = self.pending[0] if self.pending else None
                service = e["seq"] if e and e["kind"] == "dma-call" and e["bytes"] == size else None
                self.emit("coherent", bytes=size, cpu=result[0], dma=result[1], service=service,
                          **self.queue_hint())
            return result

        self.patch(mem, "coherent", coherent)

    def backing(self, a, rw, val):
        if self.active and a in REGS and isinstance(val, int):
            e, seen = self.pending if self.pending else (None, None)
            # Link only calls on the correct regmap while still in that ARM service.
            match = (e and e["kind"] == "regmap-call" and e["address"] == a and
                     self.h.u.reg_read(self.abi.PC) == e["pc"])
            m = self.emit("backing", **REGS[a], direction=rw, width=4, value=val & 0xffffffff,
                          service=e["seq"] if match else None)
            if match:
                seen.append(m)

    def bind_model(self):
        mem = getattr(getattr(self.wire, "peer", None), "h", None)
        if not all(callable(getattr(mem, n, None)) for n in ("get32", "put32")):
            return
        if self.wrapped(mem, "get32"):
            return
        get, put = mem.get32, mem.put32

        def read(a, *args, **kw):
            v = get(a, *args, **kw)
            self.backing(a, "R", v)
            return v

        def write(a, v, *args, **kw):
            rc = put(a, v, *args, **kw)
            self.backing(a, "W", v)
            return rc

        self.patch(mem, "get32", read)
        self.patch(mem, "put32", write)
        self.coverage["backing"] = dict(attached_at=self.wire.pos, note="only existing calls to these instance methods")

    def bind_rv(self):
        if self.gate_elf is None or self.armed_rv:
            return
        try:
            from unicorn import UC_HOOK_MEM_READ_AFTER
            from unicorn.riscv_const import UC_RISCV_REG_PC
            mem = getattr(getattr(self.wire, "peer", None), "h", None)
            rv = getattr(mem, "cpu", None)
            if rv is None:
                raise ValueError("no existing RV CPU at this frontier")
            start, body, digest = linked_sample(self.gate_elf)
            if not (executable_span(rv, WRAPPER_CALL, 4) and executable_span(rv, start, len(body))):
                raise ValueError("selected executable spans unavailable")
            # Only reads of already mapped executable CODE, never the six IO addresses.
            insn = int.from_bytes(rv.mem_read(WRAPPER_CALL, 4), "little")
            if jal_ra_target(WRAPPER_CALL, insn) != GATE_ENTRY or bytes(rv.mem_read(start, len(body))) != body:
                raise ValueError("live wrapper JAL or sample bytes differ from selected gate")

            def load(vm, op, a, width, value, _):
                if self.active and width == 4 and a in GATE:
                    pc = vm.reg_read(UC_RISCV_REG_PC)
                    if start <= pc < start + len(body):
                        self.emit("rv-load", **REGS[a], direction="R", width=width,
                                  value=value & 0xffffffff, pc=pc)

            self.hook(rv, UC_HOOK_MEM_READ_AFTER, load, min(GATE), max(GATE)+3)
            self.armed_rv = True
            self.coverage["rv"] = dict(attached_at=self.wire.pos, sample_start=start,
                                       sample_end_exclusive=start+len(body), gate_elf_sha256=digest,
                                       live_sample_and_wrapper_jal_checked=True)
        except Exception as exc:
            # Do not substitute a memory peek, a zero, or a firmware run.
            self.coverage["rv"] = f"unavailable: {type(exc).__name__}: {exc}"

    def bind_arm_hooks(self):
        from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE

        u = self.h.u
        target = self.h.sym.get("airoha_npu_wlan_alloc_queue_mem")
        if target is not None:
            def provider(vm, pc, size, _):
                p, dev, dma_dev, n, stride, entry, event = [vm.reg_read(r) for r in self.abi.A[:7]]
                self.emit("provider-geometry", **self.location(call=True), provider=p, device=dev,
                          dma_device=dma_dev, entries=n, stride_bytes=stride, software_entry_bytes=entry,
                          event_arg=event, **self.queue_hint())

            self.hook(u, UC_HOOK_CODE, provider, target[0], target[0])
        if self.arm_aperture is None:
            return
        lo, hi = [self.arm_aperture + a - SOC for a in (min(REGS), max(REGS)+3)]

        def access(direction):
            def observed(vm, op, guest, width, value, _):
                a = SOC + guest - self.arm_aperture
                if self.active and a in REGS:
                    self.emit("arm-access", **REGS[a], **self.location(), guest_address=guest,
                              direction=direction, width=width,
                              value=value & 0xffffffff if width == 4 else None,
                              raw_access_value=value & ((1 << (width*8))-1))
            return observed

        self.hook(u, UC_HOOK_MEM_WRITE, access("W"), lo, hi)
        self.coverage["arm_direct"] = dict(guest_aperture=self.arm_aperture, write_hook=True, read_after=False)
        try:
            from unicorn import UC_HOOK_MEM_READ_AFTER
            self.hook(u, UC_HOOK_MEM_READ_AFTER, access("R"), lo, hi)
            self.coverage["arm_direct"]["read_after"] = True
        except Exception as exc:
            self.coverage["arm_direct"]["read_unavailable"] = type(exc).__name__

    def __enter__(self):
        self.active = True
        try:
            self.emit("milestone", name="attach-before-constructor")
            self.bind_external()
            self.bind_coherent()
            self.bind_model()
            self.bind_rv()
            self.bind_arm_hooks()
        except BaseException:
            self.close()
            raise
        return self

    def run_start(self, start):
        """Delegate to the *existing* Start. Stop logging before any later tests."""
        if not self.active or (start.h is not self.h or start.w is not self.w or start.wire is not self.wire):
            raise ValueError("Start does not have the observed constructor owner")
        self.emit("milestone", name="start-enter")
        self.bind_external()  # Start.__init__ installed Start.external (s8:65).
        self.bind_coherent()
        self.bind_model()
        self.bind_rv()
        old = start.call

        def call(stage, *args, **kw):
            if not self.active:
                return old(stage, *args, **kw)
            self.phase = stage
            self.emit("milestone", name=stage+"-enter")
            try:
                rc = old(stage, *args, **kw)
                self.emit("milestone", name=stage+"-return", rc=rc)
                return rc
            finally:
                if stage == "hardware":
                    self.close()

        self.patch(start, "call", call)
        return start.run()

    def close(self):
        self.active = False
        for vm, handle in reversed(self.hooks):
            vm.hook_del(handle)
        self.hooks.clear()
        for obj, attr, old, new, local in reversed(self.patches):
            if getattr(obj, attr, None) is new:
                if local:
                    setattr(obj, attr, old)
                else:
                    delattr(obj, attr)
        self.patches.clear()

    def __exit__(self, *exc):
        self.close()

    def result(self):
        return dict(schema="hostadpt-offline/1", input_receipt=self.input_receipt,
                    coverage=self.coverage, events=self.events, joins=analyze(self.events, self.request))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("adapter", type=Path, help="trusted private offline child adapter; see HOSTADPT.md")
    ap.add_argument("--output", type=Path, required=True, help="new private JSON file")
    ap.add_argument("--require-agreement", action="store_true",
                    help="exit nonzero without the observed 301/339 frontier and a complete RV/host join")
    args = ap.parse_args()
    with args.output.open("x", encoding="utf-8") as fd:
        opts, constructor, start_factory = runpy.run_path(str(args.adapter))["configure"]()
        tap = Observer(**opts)
        try:
            with tap:
                constructor()
                tap.run_start(start_factory())
        finally:
            result = tap.result()
            json.dump(result, fd, indent=2)
            fd.write("\n")
    join = result["joins"]
    return int(args.require_agreement and not (join["reached_301_then_339"] and
               join["all_six_host_values"] and join["any_complete_rv_agreement"]))


if __name__ == "__main__":
    raise SystemExit(main())
