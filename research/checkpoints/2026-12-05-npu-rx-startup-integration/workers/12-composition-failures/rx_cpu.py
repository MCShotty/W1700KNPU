"""Offline pairing, observer, and standalone RV32 regression runner.

Never publishes an image. The only guest writes done here are in a new synthetic
standalone VM, not in the reset collector. Unicorn is imported only for live runs.
"""
import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import struct

from rx_replay import (
    ARGC, BASE, CASES, DIAG, DIAG_RET, ENABLE, FAILED, FILLED, FREE, GET,
    NATIVE, NATIVE_END, POOL, POOL_WORD, PRE, PRESET, REGS, RING, RING_BYTES,
    SAVED_BASE, SLOTS, STRIDE, TOTAL, U32, W19, WAIT, WAIT_RET, EvidenceError,
    Route, digest, header, new_tape, packet, replay, require, same_effects, ticket, word,
)
import w19_reference as ref

W18_CODE = '27be42175bf845f0580f2897176a6b0712eed65ff91200ee1f42e5ec44ee701c'
W18_DATA = '3ce199e557fa135875b30ac5b0ad180ca5313b06dfbb0b09d3aa6f02e66cc6f2'
HERE = Path(__file__).resolve().parent
LEAF = HERE.parent / '2026-12-05-cold-init-leaves'
CONFIG = 'rx-startup-local/v1'
PREFIX, PREFIX_LEN, LEAF_ADDR = 0x84055600, 194, 0x84055800  # s6/s7
PAGE, STACK, STOP = 0x1000, 0x86010000, 0x86020000
AREAS = ((0x3e900000, 0x6000), (RING-PAGE, 0x12000), (0x1fb50000, 0x6000))
SAVED = (2, 3, 4, 8, 9, *range(18, 28))
VOLATILE = (5, 6, 7, *range(10, 18), *range(28, 32))


def pin(s):
    return isinstance(s, str) and len(s) == 64 and all(c in '0123456789abcdef' for c in s)


def pinned(path, expected):
    require(pin(expected), f'{path}: need a full preapproved SHA-256', 'unsupported')
    data = path.read_bytes()
    require(digest(data) == expected, f'{path}: not in the declared SHA-256 allowlist')
    return data


def local_dir(home, name):
    path = (home / name).resolve()
    require(not Path(name).is_absolute() and path.is_relative_to(home) and path != home,
            'use a private local export beneath the config directory', 'unsupported')
    return path


def num(x):
    v = int(x, 0) if isinstance(x, str) else x
    require(word(v), 'non-RV32 metadata field', 'unsupported')
    return v


@dataclass(frozen=True)
class Edge:
    start: int
    link: int
    target: int


def edge(code, site):
    """Decode a declared linking instruction, never find sites by byte scanning."""
    i = site-BASE
    require(i >= 0 and i+4 <= len(code) and site % 2 == 0, 'call site outside CODE', 'unsupported')
    j, = struct.unpack_from('<I', code, i)
    if j & 0xfff == 0xef:  # JAL ra, immediate
        v = (j >> 31) << 20 | ((j >> 21) & 0x3ff) << 1 | ((j >> 20) & 1) << 11 | ((j >> 12) & 255) << 12
        return Edge(site, site+4, (site + ((v ^ 0x100000) - 0x100000)) & U32)
    require(i >= 4 and j & 0xfffff == 0x80e7, 'need JAL ra or AUIPC/JALR ra,ra', 'unsupported')
    u, = struct.unpack_from('<I', code, i-4)
    require(u & 0xfff == 0x97, 'missing matching AUIPC ra', 'unsupported')
    imm = ((j >> 20) ^ 2048) - 2048
    return Edge(site-4, site+4, (site-4 + (u & 0xfffff000) + imm) & 0xfffffffe)


@dataclass
class View:
    code: bytes
    data: bytes
    ids: dict
    route: Route | None = None


def read_view(folder, row, raw_code, raw_data):
    require(pin(raw_code) and pin(raw_data), 'missing raw pair identity in trusted metadata', 'unsupported')
    ids = dict(raw_code=raw_code, raw_data=raw_data,
               copied=row['copied'], runtime_data=row['runtime_data'])
    require(all((folder / n).resolve().parent == folder for n in ('CODE', 'DATA')),
            'view files must stay in their export directory', 'unsupported')
    return View(pinned(folder / 'CODE', ids['copied']), pinned(folder / 'DATA', ids['runtime_data']), ids)


@dataclass
class Pair:
    anchor: View        # s6 selected loader view, used by the s7 gate observer
    parent: View        # s6 leaves view = W18
    startup: View       # coordinator checked-loader view of relink
    tables: int         # preserved W18 L2-observer split
    include_reset_tapes: bool


def load_pair(path, leaf_dir=LEAF):
    """Trust specific reviewed receipt fields; do not mint pins from inputs.

    s6's build and loader row identities have distinct raw/runtime lifetimes.
    The coordinator supplies the corresponding reviewed relink fields, plus a
    proved site and symbol extent. This runner does not qualify that build.
    """
    path = Path(path).resolve()
    config = json.loads(path.read_bytes())
    require(config['schema'] == CONFIG, 'unknown local binding schema', 'unsupported')
    w18_dir = local_dir(path.parent, config['w18_export'])
    child_dir = local_dir(path.parent, config['startup_view'])
    m = json.loads((leaf_dir / 'PAIR.json').read_bytes())
    b, rows = m['build'], m['loader']['rows']
    require((b['code'], b['raw_data']) == (W18_CODE, W18_DATA), 'not the s1 W18 parent')
    anchor = read_view(local_dir(w18_dir, 'selected'), rows['parent'], b['parent_code'], b['parent_data'])
    parent = read_view(local_dir(w18_dir, 'leaves'), rows['candidate'], b['code'], b['raw_data'])
    c = config['startup']
    require((c['parent_code'], c['parent_data']) == (W18_CODE, W18_DATA), 'wrong relink parent')
    startup = read_view(child_dir, c, c['code'], c['raw_data'])
    require(startup.ids['raw_code'] != W18_CODE and startup.ids['copied'] != parent.ids['copied'],
            'candidate is not a distinct relink')
    site = num(config['rx_call_pc'])
    old, new = edge(parent.code, site), edge(startup.code, site)
    entry, size = num(c['rx']['pc']), num(c['rx']['bytes'])
    require((old.start, old.link) == (new.start, new.link) and (old.target, new.target) == (NATIVE, entry),
            'declared call does not retarget native RX to declared replacement')
    require(any(lo <= old.start < old.link <= hi for lo, hi in
                ((PREFIX, PREFIX+PREFIX_LEN), (LEAF_ADDR, LEAF_ADDR+num(b['leaf_bytes'])))),
            'declared RX site is not within a W18 overlay')
    require(BASE <= NATIVE < NATIVE_END <= BASE+len(parent.code) and
            BASE <= entry < entry+size <= BASE+len(startup.code) and
            (entry+size <= NATIVE or NATIVE_END <= entry) and
            all(not entry <= at < entry+size for at in (*ARGC, site, new.link)),
            'unsupported RX extent')
    parent.route = Route(NATIVE, NATIVE_END, old.link, site)
    startup.route = Route(entry, entry+size, new.link, site)
    include = config.get('include_reset_tapes', False)
    require(type(include) is bool, 'include_reset_tapes is a boolean', 'unsupported')
    return Pair(anchor, parent, startup, num(b['symbols']['tables']['pc']), include)


class Recorder:
    def __init__(self, vm, route, *, hart=None, replies=None):
        from unicorn import riscv_const as rv
        self.vm, self.route, self.replies = vm, route, replies
        self.hart = hart if hart is not None else (lambda: 0)
        self.x = [getattr(rv, f'UC_RISCV_REG_X{i}') for i in range(32)]
        self.pc = rv.UC_RISCV_REG_PC
        self.tape = new_tape('reset' if replies is None else 'standalone', route)
        self.rows = self.tape['events']
        self.frame, self.pending = None, None

    def reg(self, i):
        return self.vm.reg_read(self.x[i]) & U32

    def emit(self, tag, *fields):
        self.rows.append([len(self.rows), self.hart(), tag, *fields])

    def enter_site(self, vm, pc, length, _):
        if self.hart() == 0:
            require(not self.rows, 'multiple coordinator RX edges', 'ambiguous')
            self.emit('site', pc, self.route.entry, self.route.link)

    def instruction(self, vm, pc, length, _):
        if self.hart() != 0:
            require(not self.frame or pc != self.route.entry, 'overlapping hart RX entries', 'ambiguous')
            return
        if pc == self.route.entry:
            n = int(self.route.site is not None)
            require(len(self.rows) == n and self.frame is None, 'unpaired or repeated RX invocation', 'ambiguous')
            ra = self.reg(1)
            require(ra == self.route.link, 'RX arrived from another return link', 'ambiguous')
            self.frame = tuple(self.reg(i) for i in SAVED)
            self.emit('rx-in', pc, ra, self.frame[0])
        elif self.frame is not None and self.pending is not None:
            target, link, sp = self.pending
            require((pc, self.reg(2)) == (link, sp), 'unmatched helper return into RX body', 'ambiguous')
            self.emit('helper-out', target, pc, self.reg(10))
            self.pending = None

    def helper(self, vm, pc, length, _):
        if self.hart() != 0 or self.frame is None or self.pending is not None:
            return  # real nested helper work is outside the caller-local stream
        link, sp = self.reg(1), self.reg(2)
        require(self.route.entry < link < self.route.end, 'helper link outside RX', 'ambiguous')
        args = [self.reg(i) for i in range(10, 10+ARGC[pc])]
        self.emit('helper-in', pc, link, args)
        self.pending = (pc, link, sp)
        if self.replies is not None:  # only reachable in standalone
            a0 = self.replies(self, pc, args)
            for i in VOLATILE:
                vm.reg_write(self.x[i], 0xba760000+i)
            vm.reg_write(self.x[10], a0)
            vm.reg_write(self.pc, link)
            # Resume hook at the actual next RX instruction measures a0.

    def return_to_caller(self, vm, pc, length, _):
        if self.hart() != 0 or self.frame is None:
            return
        require(self.pending is None, 'RX exit without helper resume', 'absent')
        require(tuple(self.reg(i) for i in SAVED) == self.frame, 'RX changed callee-saved registers or SP')
        self.emit('rx-out', pc, self.reg(10), self.reg(2))
        self.frame = None

    def fallback(self, vm, pc, length, _):
        if self.hart() == 0:
            raise EvidenceError('mismatch', 'startup reset executed native RX instead of only its bound replacement')

    def bus(self, vm, op, a, n, v, _):
        if self.hart() != 0 or self.frame is None or self.pending is not None:
            return
        from unicorn import UC_MEM_READ
        pc = vm.reg_read(self.pc)
        require(self.route.entry <= pc < self.route.end, 'unattributed memory access inside RX window', 'ambiguous')
        sp, top = self.reg(2), self.frame[0]
        if top-PAGE <= sp <= a and a+n <= top:
            return  # this routine's private RV32 stack frame
        if op == UC_MEM_READ:
            v = int.from_bytes(vm.mem_read(a, n), 'little')
        self.emit('r' if op == UC_MEM_READ else 'w', a, n, v & ((1 << (8*n))-1))

    def attach(self, hook):
        from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
        r = self.route
        hook(UC_HOOK_CODE, self.instruction, begin=r.entry, end=r.end-1)
        for target in ARGC:
            hook(UC_HOOK_CODE, self.helper, begin=target, end=target)
        if r.site is not None:
            hook(UC_HOOK_CODE, self.enter_site, begin=r.site, end=r.site)
            hook(UC_HOOK_CODE, self.return_to_caller, begin=r.link, end=r.link)
            if r.entry != NATIVE:
                hook(UC_HOOK_CODE, self.fallback, begin=NATIVE, end=NATIVE)
        hook(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.bus, begin=1, end=0)

    def seal(self):
        require(self.frame is None and self.pending is None, 'observation ended inside RX or a helper', 'absent')
        self.tape['closed'] = True  # caller must establish the emulator end boundary first
        return self.tape


def areas_zero():
    return [bytearray(n) for _, n in AREAS]


def set_word(images, a, value):
    for (lo, n), m in zip(AREAS, images):
        if lo <= a <= lo+n-4:
            struct.pack_into('<I', m, a-lo, value)
            return
    raise ValueError(f'not an isolated RX area: {a:#x}')


def initial_images(case):
    out = areas_zero()
    ring = out[1]
    if case.w19:
        arena = bytes(range(256))*256
    else:
        # Some retained slots already look issued. Byte appearance is not causality.
        arena = bytearray((0x9d + 73*i + 29*(i >> 8)) & 255 for i in range(2*RING_BYTES))
        for k in range(0, TOTAL, 3):
            i = k*STRIDE+4
            old, = struct.unpack_from('<I', arena, i)
            struct.pack_into('<II', arena, i, header(old), packet(POOL, ticket(k)))
        ring[:PAGE], ring[-PAGE:] = b'\xa7'*PAGE, b'\x5c'*PAGE
        for off, v in ((8, 7), (12, 5), (24, 31), (28, 12)):
            set_word(out, REGS+off, v)
    ring[PAGE:-PAGE] = arena
    for a, v in {**PRESET, POOL_WORD: 0 if case.delays else POOL,
                 FAILED: case.failed, FILLED: case.filled}.items():
        set_word(out, a, v)
    return out


def check_images(case, after):
    """Check exact final synthetic memory independently of recorded writes."""
    expect = initial_images(case)
    missed = set(case.refused)
    failed, filled = (case.failed+len(missed)) & U32, (case.filled+TOTAL-len(missed)) & U32
    for a, v in ((FAILED, failed), (FILLED, filled), (POOL_WORD, POOL),
                 (PRE, PRESET[PRE] | 0x80000000), (ENABLE, PRESET[ENABLE] | 4)):
        set_word(expect, a, v)
    for r in range(2):
        base, reg = RING + r*RING_BYTES, REGS+r*16
        for a, v in ((SAVED_BASE+4*r, base), (reg, base & 0x1fffffff),
                     (reg+4, (PRESET[reg+4] & 0xffffe000) | 0x400), (reg+8, 0x3ff), (reg+12, 0)):
            set_word(expect, a, v)
    for k in range(TOTAL):
        i = PAGE + k*STRIDE
        if k not in missed:
            old, = struct.unpack_from('<I', expect[1], i+4)
            struct.pack_into('<II', expect[1], i+4, header(old), packet(POOL, ticket(k)))
        require(after[1][i:i+STRIDE] == expect[1][i:i+STRIDE],
                f'{"retained" if k in missed else "issued"} descriptor differs: ring {k//SLOTS}, index {k%SLOTS}')
    require(after[1][:PAGE] == expect[1][:PAGE] and after[1][-PAGE:] == expect[1][-PAGE:], 'ring guard changed')
    for i, label in ((0, 'SRAM'), (2, 'MMIO')):
        if after[i] != expect[i]:
            p = next((j for j, (a, b) in enumerate(zip(after[i], expect[i])) if a != b), 0)
            raise EvidenceError('mismatch', f'{label} differs at {AREAS[i][0]+p:#x}')
    counters = [struct.unpack_from('<I', after[0], a-AREAS[0][0])[0] for a in (FAILED, FILLED)]
    return dict(memory=[digest(m) for m in after], failed_counter=counters[0], filled_counter=counters[1])


def run_case(view, name):
    from unicorn import UC_ARCH_RISCV, UC_MODE_RISCV32, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, Uc
    case = CASES[name]
    vm = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    vm.mem_map(BASE, (len(view.code)+PAGE-1)&-PAGE, UC_PROT_READ | UC_PROT_EXEC)
    vm.mem_write(BASE, view.code)
    for (a, n), b in zip(AREAS, initial_images(case)):
        vm.mem_map(a, n, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_write(a, bytes(b))
    vm.mem_map(STACK, PAGE, UC_PROT_READ | UC_PROT_WRITE)
    vm.mem_map(STOP, PAGE, UC_PROT_READ | UC_PROT_EXEC)
    r = Route(view.route.entry, view.route.end, STOP)
    refused = set(case.refused)
    asks = delays = 0

    def replies(rec, pc, args):
        nonlocal asks, delays
        if pc == GET:
            return RING
        if pc == FREE:
            require(asks < TOTAL, 'extra controlled free-ID request')
            k, asks = asks, asks+1
            return U32 if k in refused else ticket(k)
        if pc == WAIT:
            delays += 1
            require(args == [100] and delays <= case.delays, 'unexpected controlled wait request')
            if delays == case.delays:
                vm.mem_write(POOL_WORD, struct.pack('<I', POOL))
                rec.emit('provide', POOL_WORD, POOL)
            return WAIT_RET
        return DIAG_RET

    rec = Recorder(vm, r, replies=replies)
    for i in range(1, 32):
        vm.reg_write(rec.x[i], 0x20cc1230+13*i)
    vm.reg_write(rec.x[1], STOP)
    vm.reg_write(rec.x[2], STACK+0xf80)
    rec.attach(vm.hook_add)
    vm.emu_start(r.entry, STOP, count=350000)
    require(vm.reg_read(rec.pc) == STOP, 'controlled RX did not reach return within instruction budget', 'absent')
    # Unicorn stops before executing the sentinel; sample the returned state.
    rec.return_to_caller(vm, STOP, 0, None)
    tape = rec.seal()
    tape.update(case=name, binding=view.ids)
    result = replay(tape, case)
    memory = check_images(case, [bytes(vm.mem_read(a, n)) for a, n in AREAS])
    return tape, result, memory


def run_pair(pair, *, captures=None, old_code=None):
    views = dict(w18=pair.parent, startup=pair.startup)
    if old_code is not None:
        code = pinned(old_code, ref.META['selected'])
        require(digest(code[NATIVE-BASE:NATIVE_END-BASE]) == ref.META['routine_body'], 'bad W19 span')
        views['w19-native'] = View(code, b'', dict(standalone_code=ref.META['selected']),
                                   Route(NATIVE, NATIVE_END, STOP))
    if captures is not None:
        captures.mkdir(mode=0o700, exist_ok=False)
    report = dict(schema='rx-standalone-pair/v1', physical=False, release=False,
                  bindings={k: {**v.ids, 'route': asdict(v.route)} for k, v in views.items()},
                  w19_reference={'source': 's5/RX_SETUP.json', **ref.META}, cases={})
    for name, case in CASES.items():
        runs = {}
        for role, view in views.items():
            if role == 'w19-native' and name not in W19:
                continue
            tape, result, memory = run_case(view, name)
            if name in W19:
                ref.compare(name, result, memory, role)
            if captures is not None:
                with (captures / f'{name}.{role}.json').open('x') as f:
                    json.dump(dict(tape=tape, after=memory), f, separators=(',', ':'))
            runs[role] = (result, memory)
        for role, (result, _) in runs.items():
            same_effects(runs['w18'][0], result, f'{name} / {role}')
        report['cases'][name] = dict(inputs=asdict(case), after={k: m for k, (_, m) in runs.items()},
            replay={k: r.summary for k, (r, _) in runs.items()}, ordered_effects_match=True,
            exact_synthetic_descriptors_and_guards=True, s5_matches=list(runs) if name in W19 else [])
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd', required=True)
    live = sub.add_parser('standalone')
    live.add_argument('--local', type=Path, default=HERE/'rx-local.json')
    live.add_argument('--captures', type=Path, help='new private directory for caller tapes only')
    live.add_argument('--w19-archive', type=Path, help='cross-check the frozen projection against local s5')
    live.add_argument('--w19-code', type=Path, help='optional preexisting local W19 selected CODE; s5 pin only')
    rep = sub.add_parser('replay')
    rep.add_argument('capture', type=Path)
    rep.add_argument('--case', choices=CASES)
    rep.add_argument('--slots', action='store_true')
    a = p.parse_args()
    try:
        if a.cmd == 'standalone':
            if a.w19_archive is not None:
                ref.check_archive(a.w19_archive)
            out = run_pair(load_pair(a.local), captures=a.captures, old_code=a.w19_code)
        else:
            record = json.loads(a.capture.read_bytes())
            tape = record.get('tape', record)
            require('case' not in tape or tape['case'] == a.case, 'supply the capture\'s explicit --case')
            r = replay(tape, CASES[a.case] if a.case else None)
            out = {'replay': r.summary}
            if a.slots:
                out['slots'] = [dict(asdict(s), ring_index=s.ring_index) for s in r.slots]
    except (ValueError, KeyError, TypeError, OSError) as exc:
        p.exit(1, f'{exc}\n')
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
