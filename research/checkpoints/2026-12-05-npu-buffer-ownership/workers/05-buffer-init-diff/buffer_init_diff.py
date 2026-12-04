"""Offline native RV32 vs worker-spec effects for 84004ccc and 84004e76.

The input is a full, pinned raw CODE image. Guest addresses are integers,
not host pointers. Only the normal one-argument getter boundary is stubbed.
"""

import argparse
from dataclasses import dataclass, field
from hashlib import sha256
from itertools import zip_longest
import json
import os
from pathlib import Path


PINS = {  # s1: raw CODE, not ELF or an excerpt
    "production": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    "w20": "9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e",
    "retail": "e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643",
}
ENV = {"production": "W22_TX7", "w20": "W22_PARENT", "retail": "W22_RETAIL"}
BASE, PAGE = 0x84000000, 0x1000
SELECT, INIT = 0x84004CCC, 0x84004E76
RET_PC = {SELECT: 0x84004D0C, INIT: 0x84004F48}
GETTER, DELAY = 0x84005200, 0x8400420A
CALL_SITES = (0x84004EC8, 0x84004EEC, 0x84004F2A)
RAM, RAM_SIZE, GP = 0x3E900000, 0x5000, 0x3E9013A8
POOL_SLOT = 0x3E90469C
STACK, SP, END = 0x46400000, 0x46400FC0, 0x46510000
PRESERVED = (1, 2, 3, 4, 8, 9, *range(18, 28))  # includes original ra
POINTERS = (GP + 0x7E0, GP + 0x7DC, 0x3E901BC0)
CURSORS = (0x3E901BA4, GP + 0x7D8, 0x3E901BB4, GP + 0x7EC)
LEFT, RIGHT = bytes(range(0x91, 0xA1)), bytes(range(0xC1, 0xD1))
GUARD = len(LEFT)
BUDGET = 300_000
SCHEMA = "buffer-init-effects-v1"


class CheckError(RuntimeError):
    pass


def need(ok, why):
    if not ok:
        raise CheckError(why)


def sha(blob):
    return sha256(blob).hexdigest()


def page_up(n):
    return (n + PAGE - 1) & -PAGE


@dataclass(frozen=True)
class Image:
    role: str
    code: bytes = field(repr=False)
    digest: str = field(init=False)

    def __post_init__(self):
        need(self.role in PINS and type(self.code) is bytes, "unknown raw CODE role/type")
        digest = sha(self.code)
        need(digest == PINS[self.role],
             f"{self.role}: raw CODE SHA-256 {digest}, expected {PINS[self.role]}")
        need(GETTER + 2 <= BASE + len(self.code), "pinned CODE does not cover routine/getter PCs")
        object.__setattr__(self, "digest", digest)

    @classmethod
    def read(cls, role, path):
        return cls(role, Path(path).read_bytes())


@dataclass(frozen=True)
class Scene:
    first: int
    second: int
    pool: int
    last: int

    def windows(self):
        return (("table_8a", self.first, 0x8000), ("table_12", self.second, 0xE000),
                ("pool", self.pool, 0xE000))


# Synthetic placement only. The second case changes both pointers and address order.
SCENES = {
    "resident": Scene(0x46200020, 0x46220040, 0x46240060, 0x46260080),
    "reordered": Scene(0x46220120, 0x46200142, 0x46240300, 0x46260120),
}


@dataclass
class Effects:
    events: list[tuple[str, int, int, int]]
    data: dict[str, tuple[int, bytes]]  # base and full region, no CPU stack
    returned: int | None              # None = void, no a0 result specified


def seed(scene):
    ram = bytearray(b"\xbd" * RAM_SIZE)
    offset = POOL_SLOT - RAM
    ram[offset:offset + 4] = scene.pool.to_bytes(4, "little")
    regions = {"globals": (RAM, bytes(ram)), "stack": (STACK, b"\xd7" * PAGE),
               "pointee_1d": (scene.last & -PAGE, b"\x69" * PAGE)}
    for i, (name, start, size) in enumerate(scene.windows()):
        lo = (start - GUARD) & -PAGE
        hi = page_up(start + size + GUARD)
        mem = bytearray(bytes([0x81 + i]) * (hi - lo))
        off = start - lo
        mem[off - GUARD:off] = LEFT
        mem[off + size:off + size + GUARD] = RIGHT
        regions[name] = (lo, bytes(mem))
    ranges = sorted((base, base + len(blob)) for base, blob in regions.values())
    need(all(hi <= next_lo for (_, hi), (next_lo, _) in zip(ranges, ranges[1:])),
         "overlapping fixture regions")
    need(all(start % 2 == 0 and start != 0 for _, start, _ in scene.windows()) and
         scene.last != 0 and scene.last % 4 == 0 and SP % 16 == 0, "unaligned/zero fixture")
    return regions


def oracle(entry, scene, before):
    """Independent worker model (s4/s5); does not consume native events or PCs."""
    need(entry in (SELECT, INIT), "unknown routine")
    events = [("w", addr, 4, value) for addr, value in (
        (0x3E901B9C, 0x1C), (0x3E901BA0, 0), (0x3E901BA8, 0x1D), (0x3E901BAC, 0),
        (0x3E901BB8, 0x13), (0x3E901BBC, 0), (0x3E901BC4, 0x14), (0x3E901BC8, 0),
    )]
    if entry == INIT:
        events += [("call", GETTER, 0x8A, scene.first), ("w", GP + 0x7E0, 4, scene.first)]
        events.extend(("w", scene.first + 2*i, 2, i) for i in range(0x4000))
        events += [("w", 0x3E901BA4, 2, 0), ("w", GP + 0x7D8, 2, 0),
                   ("call", GETTER, 0x12, scene.second), ("w", GP + 0x7DC, 4, scene.second)]
        events.extend(("w", scene.second + 2*i, 2, i) for i in range(0x7000))
        events.append(("r", POOL_SLOT, 4, scene.pool))
        events.extend(("w", scene.pool + 2*i, 2, 0) for i in range(0x7000))
        events += [("call", GETTER, 0x1D, scene.last), ("w", 0x3E901BC0, 4, scene.last),
                   ("w", 0x3E901BB4, 2, 0), ("w", GP + 0x7EC, 2, 0)]

    # Apply only reference writes to a fresh copy. This is not a replay of
    # the native writes, and the native poststate comes from guest RAM.
    data = {name: (base, bytearray(blob)) for name, (base, blob) in before.items() if name != "stack"}
    for kind, addr, width, value in events:
        if kind == "w":
            for base, blob in data.values():
                off = addr - base
                if 0 <= off <= len(blob) - width:
                    blob[off:off + width] = value.to_bytes(width, "little")
                    break
            else:
                raise CheckError(f"reference write outside fixture: {addr:#x}")
    return Effects(events, {k: (a, bytes(b)) for k, (a, b) in data.items()},
                   0 if entry == INIT else None)


def emulate(image, entry, scene, before):
    """Execute original instructions, including both counted fills and the zero pass."""
    need(isinstance(image, Image) and entry in RET_PC, "expected a pinned image and routine")
    try:
        from unicorn import (Uc, UcError, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_PROT_READ,
                             UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE, UC_HOOK_MEM_READ,
                             UC_HOOK_MEM_WRITE, UC_MEM_WRITE)
        from unicorn import riscv_const as rv
    except ImportError as e:
        raise CheckError("native checks require Unicorn 2.x with RV32 support") from e

    vm = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    vm.mem_map(BASE, page_up(len(image.code)), UC_PROT_READ | UC_PROT_EXEC)
    vm.mem_write(BASE, image.code)  # loader only, before installing any hook
    vm.mem_map(END, PAGE, UC_PROT_READ | UC_PROT_EXEC)  # stop before executing here
    for addr, blob in before.values():
        vm.mem_map(addr, len(blob), UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_write(addr, blob)

    regs = [getattr(rv, f"UC_RISCV_REG_X{i}") for i in range(32)]
    init = [0] + [0x1BEB0010 + 17*i for i in range(1, 32)]
    init[1:4] = [END, SP, GP]  # x3, not a hidden a0 argument
    for i in range(1, 32):
        vm.reg_write(regs[i], init[i])

    def reg(i):
        return vm.reg_read(regs[i]) & 0xFFFFFFFF

    events, stack_ops, links, exits = [], [], [], []
    getter_results = {0x8A: scene.first, 0x12: scene.second, 0x1D: scene.last}
    marks = {0x84004EDE: ("table_8a", 10, 15), 0x84004F02: ("table_12", 10, 15),
             0x84004F28: ("pool", 15, 14)}
    pending, fault, pc, steps = None, None, None, 0

    def stop_bad(why):
        nonlocal fault
        if fault is None:
            fault = why
        vm.emu_stop()

    def code_hook(_vm, addr, _size, _):
        nonlocal pc, pending, steps
        previous, pc = pc, addr
        if addr == GETTER:
            slot = len(links)
            arg, link, sp = reg(10), reg(1), reg(2)
            if (entry != INIT or slot >= len(CALL_SITES) or previous != CALL_SITES[slot]
                    or link != previous + 2 or sp != SP - 16 or sp % 16
                    or reg(3) != GP or reg(4) != init[4] or arg not in getter_results):
                stop_bad(f"unexpected getter entry: caller={previous!r} a0={arg:#x} ra={link:#x} sp={sp:#x}")
                return
            value = getter_results[arg]
            links.append((previous, link, sp))
            events.append(("call", addr, arg, value))
            pending = (link, value, slot)
            vm.emu_stop()  # resume at the CPU-produced link, not inside the getter
            return
        if addr == DELAY:
            stop_bad("delay path is outside the initially-resident pool fixture")
            return
        steps += 1
        if not entry <= addr <= RET_PC[entry] or steps > BUDGET:
            stop_bad(f"escaped routine or exhausted instruction budget at {addr:#x}")
            return
        if addr in marks:
            name, cursor_reg, limit_reg = marks[addr]
            exits.append((name, len(events), reg(cursor_reg), reg(limit_reg)))

    def mem_hook(_vm, access, addr, width, value, _):
        writing = access == UC_MEM_WRITE
        on_stack = STACK <= addr and addr + width <= STACK + PAGE
        if writing:
            value &= (1 << (width * 8)) - 1
        elif on_stack or (addr == POOL_SLOT and width == 4):
            value = int.from_bytes(vm.mem_read(addr, width), "little")
        else:
            stop_bad(f"unexpected load at {addr:#x}, width {width}, pc {pc!r}")
            return
        op = "w" if writing else "r"
        if on_stack:
            stack_ops.append((len(events), pc, op, addr, width, value, reg(2)))
        else:
            events.append((op, addr, width, value))

    vm.hook_add(UC_HOOK_CODE, code_hook)
    vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, mem_hook)
    resume = entry
    for _ in range(1 + len(CALL_SITES)):
        pending = None
        try:
            vm.emu_start(resume, END, count=BUDGET + 4)
        except UcError as e:
            raise CheckError(fault or f"RV32 error at pc {pc!r}: {e}") from e
        need(fault is None, fault)
        if pending is None:
            break
        need(vm.reg_read(rv.UC_RISCV_REG_PC) == GETTER, "getter did not stop at entry")
        resume, value, slot = pending
        # Exercise the caller's normal ABI: a0 is the return, other
        # temporaries/argument registers are unspecified across the call.
        for i in (5, 6, 7, *range(11, 18), *range(28, 32)):
            vm.reg_write(regs[i], 0xD00C0000 | (slot << 8) | i)
        vm.reg_write(regs[10], value)
    else:
        raise CheckError("did not complete after the supported getter returns")

    need(vm.reg_read(rv.UC_RISCV_REG_PC) == END and pc == RET_PC[entry], "wrong return path")
    for i in (0, *PRESERVED):
        need(reg(i) == init[i], f"caller register x{i} changed: {reg(i):#x} != {init[i]:#x}")
    need(len(links) == (3 if entry == INIT else 0), "wrong number of getter links")
    returned = reg(10) if entry == INIT else None
    need(entry == SELECT or returned == 0, "4e76 must return zero in a0")
    # Counts from s2/s3 on this branch, excluding time inside any stubs.
    want_steps = 21 if entry == SELECT else 54 + 4*(0x4000 + 0x7000) + 3*0x7000
    need(steps == want_steps, f"guest instruction count: {steps} != {want_steps}")

    want_exits, want_stack = [], []
    if entry == INIT:
        first_done = 10 + 0x4000
        second_done = first_done + 4 + 0x7000
        pool_done = second_done + 1 + 0x7000
        want_exits = [("table_8a", first_done, scene.first + 0x8000, 0x4000),
                      ("table_12", second_done, scene.second + 0xE000, 0x7000),
                      ("pool", pool_done, scene.pool + 0xE000, scene.pool + 0xE000)]
        want_stack = [(7, 0x84004EBC, "w", SP - 4, 4, END, SP - 16),
                      (8, 0x84004EC6, "w", SP - 8, 4, init[8], SP - 16),
                      (pool_done + 1, 0x84004F2C, "r", SP - 4, 4, END, SP - 16),
                      (pool_done + 1, 0x84004F2E, "r", SP - 8, 4, init[8], SP - 16)]
    need(exits == want_exits, f"wrong loop-exit cursor/limit/clock: {exits!r}")
    need(stack_ops == want_stack, f"wrong native stack accesses: {stack_ops!r}")
    expected_stack = bytearray(before["stack"][1])
    for _, _, op, addr, width, value, _ in want_stack:
        if op == "w":
            expected_stack[addr - STACK:addr - STACK + width] = value.to_bytes(width, "little")
    equal_bytes(bytes(vm.mem_read(STACK, PAGE)), expected_stack, "stack contents/canaries")

    data = {name: (base, bytes(vm.mem_read(base, len(blob))))
            for name, (base, blob) in before.items() if name != "stack"}
    return Effects(events, data, returned), {
        "return_pc": END, "ret_instruction": pc, "restored_x": PRESERVED,
        "getter_links_caller_ra_sp": links, "stack_clock_pc_op_addr_width_value_sp": stack_ops,
        "loop_exit_name_clock_cursor_limit": exits, "instructions_in_routine": steps,
    }


def cut(data, name, addr, n):
    base, blob = data[name]
    off = addr - base
    need(0 <= off <= len(blob) - n, f"{name}: invalid snapshot range")
    return blob[off:off + n]


def equal_bytes(got, want, where):
    if got != want:
        at = next((i for i, (a, b) in enumerate(zip(got, want)) if a != b), min(len(got), len(want)))
        raise CheckError(f"{where}: differs at byte +{at:#x}")


def compare(native, reference, scene):
    for i, (got, want) in enumerate(zip_longest(native.events, reference.events)):
        need(got == want, f"effect #{i}: native {got!r}, reference {want!r}")
    need(native.returned == reference.returned, "return value mismatch")
    need(native.data.keys() == reference.data.keys(), "region set mismatch")
    for name, addr, size in scene.windows():
        for label, start, length in (("start canary", addr - GUARD, GUARD), ("full payload", addr, size),
                                     ("end canary", addr + size, GUARD)):
            equal_bytes(cut(native.data, name, start, length), cut(reference.data, name, start, length),
                        f"{name} {label}")
    for name, (base, blob) in native.data.items():
        want_base, want_blob = reference.data[name]
        need(base == want_base, f"{name}: base mismatch")
        equal_bytes(blob, want_blob, f"{name} complete poststate at {base:#x}")


def canonical(tag, value):
    return sha(json.dumps([SCHEMA, tag, value], sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii"))


def normalize(result, scene):
    """Same encoding, independently supplied effect streams and poststates."""
    events = result.events
    writes = [e for e in events if e[0] == "w"]
    ordered = canonical("effects", events)
    ws = canonical("writes", writes)
    ds = canonical("regions", {k: (a, len(b), sha(b)) for k, (a, b) in result.data.items()})
    windows = {}
    for name, addr, size in scene.windows():
        windows[name] = {
            "start": addr, "end_exclusive": addr + size,
            "start_canary": cut(result.data, name, addr - GUARD, GUARD).hex(),
            "end_canary": cut(result.data, name, addr + size, GUARD).hex(),
            "payload_sha256": sha(cut(result.data, name, addr, size)),
        }
    return {
        "effect_sha256": canonical("result", [ordered, ws, ds, result.returned]),
        "ordered_effects_sha256": ordered, "ordered_writes_sha256": ws, "nonstack_state_sha256": ds,
        "selector_prefix_sha256": canonical("writes", writes[:8]),
        "events": len(events), "writes": len(writes), "return_a0": result.returned,
        "getter_clock_id_result": [(i, arg, ret) for i, (op, _, arg, ret) in enumerate(events) if op == "call"],
        "pool_read_clock_addr_value": [(i, addr, v) for i, (op, addr, _, v) in enumerate(events) if op == "r"],
        "pointer_write_clock_addr_width_value": [(i, a, n, v) for i, (op, a, n, v) in enumerate(events)
                                                 if op == "w" and a in POINTERS],
        "cursor_halfwords": {f"0x{addr:08x}": int.from_bytes(cut(result.data, "globals", addr, 2), "little")
                             for addr in CURSORS},
        "windows": windows,
    }


def check(image, entry, scene):
    before = seed(scene)
    reference = oracle(entry, scene, before)
    native, abi = emulate(image, entry, scene, before)
    compare(native, reference, scene)
    n, r = normalize(native, scene), normalize(reference, scene)
    need(n == r, "independently normalized outputs differ")
    return {"native": n, "reference": r, "native_abi": abi}


def matrix(images):
    rows, first_view = {}, {}
    for image in images:
        cases = {}
        for name, scene in SCENES.items():
            pair = {}
            for entry in (SELECT, INIT):
                try:
                    row = check(image, entry, scene)
                    key = (name, entry)
                    n = row["native"]
                    need(n == first_view.setdefault(key, n), "native output differs across CODE roles")
                    pair[f"{entry:08x}"] = row
                except CheckError as e:
                    raise CheckError(f"{image.role}/{name}/{entry:08x}: {e}") from e
            need(pair["84004ccc"]["native"]["ordered_writes_sha256"] ==
                 pair["84004e76"]["native"]["selector_prefix_sha256"], "selector prefix differs")
            cases[name] = pair
        rows[image.role] = {"code_sha256": image.digest, "cases": cases}
    return {"schema": SCHEMA, "clock": "zero-based synthetic CPU-effect order, not hardware time",
            "physical_lifecycle_verified": False, "images": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for role, env in ENV.items():
        parser.add_argument(f"--{role}", default=os.environ.get(env), metavar="RAW_CODE",
                            help=f"local raw CODE path (default: {env})")
    args = parser.parse_args(argv)
    if not args.production or not args.w20:
        parser.error("a comparison run requires both production and corrected W20 paths")
    try:
        # Pin ALL requested files before starting any emulation.
        images = [Image.read(role, getattr(args, role)) for role in ENV if getattr(args, role)]
        report = matrix(images)
    except (CheckError, OSError) as e:
        parser.exit(1, f"check failed: {e}\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
