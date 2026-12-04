"""Run the s2 leaf from hash-pinned, local TX7 and W20 raw CODE only."""
from __future__ import annotations

import hashlib
from pathlib import Path
from types import MappingProxyType

from catalog_diff import (ACQUIRE, IMAGE_BYTES, LOG, META, RELEASE, WORD_MASK,
                          Catalog, OrdinaryArgs, Result, State, Trace, need, predict)

PINS = MappingProxyType({
    'W22_TX7': '3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b',
    'W22_PARENT': '9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e',
})
CODE_BASE = 0x84000000
LEAF, LEAF_END = 0x84004ff8, 0x840051c4
RETURNS = (0x840050e6, 0x8400511e, 0x8400517a)
# Actual link sites, not replacement entrypoints. See s2:103,165,182,185,212,215,229,235.
CALLS = {
    0x8400500c: (ACQUIRE, 1), 0x840050d8: (RELEASE, 1),
    0x84005104: (LOG, 3), 0x84005110: (RELEASE, 1),
    0x8400515c: (LOG, 5), 0x84005168: (RELEASE, 1),
    0x8400518e: (RELEASE, 1), 0x840051a0: (LOG, 4),
}
HELPERS = frozenset(target for target, _ in CALLS.values())
PAGE = 4096
STACK, STOP = 0x46400000, 0x46510000
SP = STACK + 0xfc0
BUDGET = 32768


def signed(value: int, bits: int) -> int:
    top = 1 << (bits - 1)
    return (value ^ top) - top


def jal_ra_target(pc: int, word: int) -> int:
    need(word & 0xfff == 0xef, f'{pc:#x} is not s2 jal ra')
    disp = ((word >> 31) << 20 | ((word >> 12) & 0xff) << 12 |
            ((word >> 20) & 1) << 11 | ((word >> 21) & 0x3ff) << 1)
    return (pc + signed(disp, 21)) & WORD_MASK


def swsp(reg: int, offset: int) -> int:
    return (6 << 13) | (((offset >> 2) & 15) << 9) | ((offset >> 6) << 7) | (reg << 2) | 2


def mv(dest: int, src: int) -> int:
    return (8 << 12) | (dest << 7) | (src << 2) | 2


class RawCode:
    def __init__(self, which: str, path: Path) -> None:
        pin = PINS[which]
        code = path.read_bytes()
        digest = hashlib.sha256(code).hexdigest()
        if digest != pin:
            raise ValueError(f'{which}: wrong full raw CODE SHA-256 ({digest}); not decoding')
        self.which, self.sha256, self._code = which, digest, code

        def fetch(address: int, width: int) -> int:
            k = address - CODE_BASE
            if not 0 <= k <= len(code) - width:
                raise ValueError(f'{which}: {address:#x}/{width} outside raw CODE')
            return int.from_bytes(code[k:k + width], 'little')

        # Fail closed on a wrong base or a changed entry. Derive these checks
        # from s2:95-103, not from a saved copy of an image.
        c_addi_sp_neg32 = (1 << 12) | (2 << 7) | 1
        prologue = {
            0x4ff8: c_addi_sp_neg32, 0x4ffa: swsp(8, 0x18), 0x4ffc: mv(8, 10),
            0x5006: swsp(9, 0x14), 0x5008: swsp(1, 0x1c), 0x500a: mv(9, 11),
        }
        upper, lower = fetch(0x84004ffe, 4), fetch(0x84005002, 4)
        lock = (0x84004ffe + (upper & 0xfffff000) + signed(lower >> 20, 12)) & WORD_MASK
        need(all(fetch(CODE_BASE + k, 2) == v for k, v in prologue.items()) and
             upper & 0xfff == 0x517 and lower & 0xfffff == 0x50513 and lock == META,
             f'{which}: not the s2 ordinary entry at the proposed load address; no fallback route')
        for pc, (target, _) in CALLS.items():
            need(jal_ra_target(pc, fetch(pc, 4)) == target, f'{which}: changed s2 call at {pc:#x}')
        self.catalog = Catalog.read(fetch)

    def fresh(self) -> Native:
        return Native(self)


class Native:
    def __init__(self, view: RawCode) -> None:
        # Lazy import so hosted-only tests do not require Unicorn or an image.
        from unicorn import (Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_PROT_EXEC, UC_PROT_READ,
                             UC_PROT_WRITE, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                             UC_MEM_READ, UC_MEM_WRITE)
        from unicorn import riscv_const as rv

        self.catalog = view.catalog
        self._u = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        self._x = tuple(getattr(rv, f'UC_RISCV_REG_X{i}') for i in range(32))
        self._pc = rv.UC_RISCV_REG_PC
        self._reads, self._writes = UC_MEM_READ, UC_MEM_WRITE
        rx, rw = UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE
        self._u.mem_map(CODE_BASE, (len(view._code) + PAGE - 1) & -PAGE, rx)
        self._u.mem_write(CODE_BASE, view._code)  # initial emulator load, no code edits
        self._u.mem_map(META & -PAGE, PAGE, rw)
        self._u.mem_write(META, bytes(IMAGE_BYTES))
        self._u.mem_map(STACK, PAGE, rw)
        self._u.mem_map(STOP, PAGE, rx)
        self._u.hook_add(UC_HOOK_CODE, self._at_pc)
        self._u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self._at_mem)

    @property
    def state(self) -> State:
        return State(bytes(self._u.mem_read(META, IMAGE_BYTES)))

    def _at_pc(self, u, address: int, size: int, _) -> None:
        try:
            if LEAF <= address and address + size <= LEAF_END:
                self._steps += 1
                need(self._steps <= BUDGET, 'leaf retired-instruction budget exceeded')
                self._prev = address
            elif address in HELPERS:
                spec = CALLS.get(self._prev)
                link = u.reg_read(self._x[1])
                need(spec is not None and spec[0] == address and link == self._prev + 4,
                     'helper not reached by the intact s2 call/link')
                self._pending = (address, link, spec[1])
                u.emu_stop()  # stop before helper body; don't run guarded callers or any MMIO
            elif address == STOP:
                u.emu_stop()
            else:
                raise AssertionError(f'unexpected instruction PC {address:#x}')
        except Exception as error:
            self._fault = error
            u.emu_stop()

    def _at_mem(self, u, op: int, address: int, width: int, value: int, _) -> None:
        try:
            if SP - 0x20 <= address and address + width <= SP:
                need(width == 4 and address % 4 == 0, 'unexpected stack access')
                return
            need(op in (self._reads, self._writes), 'unexpected memory hook operation')
            if op == self._reads:
                value = int.from_bytes(u.mem_read(address, width), 'little')
                self._trace.memory('r', address, width, value)
            else:
                self._trace.memory('w', address, width, value & ((1 << (8 * width)) - 1))
        except Exception as error:
            self._fault = error
            u.emu_stop()

    def step(self, args: OrdinaryArgs) -> Result:
        definition = self.catalog.defs.get(args.addr_type)
        if definition is None or definition.args != args:
            raise ValueError('refusing a raw call with no routed definition')
        predict(self.state, definition)  # admit only safe normal transitions
        self._trace = Trace(self.catalog)
        self._prev = self._steps = 0
        self._fault = None
        u, x = self._u, self._x
        for i in range(1, 32):
            u.reg_write(x[i], 0x1beb0010 + 17 * i)
        for reg, data in {1: STOP, 2: SP, 3: 0x3e9013a8,
                          10: args.addr_type, 11: int(args.selector)}.items():
            u.reg_write(x[reg], data)
        preserved = (2, 3, 4, 8, 9, *range(18, 28))
        saved = tuple(u.reg_read(x[i]) for i in preserved)
        pc = LEAF
        while True:
            self._pending = None
            u.emu_start(pc, STOP, count=BUDGET + 1)
            if self._fault is not None:
                raise self._fault
            if self._pending is None:
                need(u.reg_read(self._pc) == STOP and self._prev in RETURNS,
                     'leaf did not reach caller by an s2 ret')
                break
            target, link, argc = self._pending
            need(u.reg_read(self._pc) == target, 'did not stop at the helper boundary')
            self._trace.helper(target, *(u.reg_read(x[10 + i]) for i in range(argc)))
            u.reg_write(x[10], 0)  # unused fixture helper result, not a device readback
            pc = link
        need(tuple(u.reg_read(x[i]) for i in preserved) == saved, 'RV32 caller ABI not preserved')
        return Result(u.reg_read(x[10]), self.state, self._trace.finish(), self._steps)
