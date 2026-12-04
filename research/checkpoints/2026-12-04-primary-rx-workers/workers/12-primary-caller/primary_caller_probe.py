#!/usr/bin/env python3
"""Compare the selected and source-stage checked-loader views. Offline only.

Native e4de/e4e4 -> f638 entry edges, then a separate e4ee -> e514 cut
with explicit incoming TX work words, real primary bodies, and no stage body.
See README_primary_caller.md for dependencies and evidence boundaries.
"""
import argparse
from hashlib import sha256
import json

import primary_caller_oracle as o

PAGE = 0x1000
# Private Unicorn RAM, not hardware/TX fixture addresses.
STACK, STACK_SIZE, SP = 0x20000000, 3 * PAGE, 0x20002000
RINGS = (o.Ring(0x21000000, 511, 0x80), o.Ring(0x21002000, 0x12d, 0x02))
W0, W1 = 0x80000010, 0x01000001
CASES = ((0, 0, 0), (2, W0, W1), (0xff, W0, W1), (1, 0, 0), (1, W0, W1))
# Same no-write ranges as s5, including the selected-only gate cells.
GATE_CELLS = ((0x3e904708, 4), (0x3e9046f8, 1), (0x3e9046f0, 4),
              (0x3e9046ec, 4), (0x3e906104, 4))


def digest(blob):
    return sha256(blob).hexdigest()


def intersects(addr, size, ranges):
    return any(addr < start + count and start < addr + size for start, count in ranges)


def identify(views, meta, hooks):
    """Additional code checks *after* stage_views has checked the actual pair hashes."""
    selected, reader, stage = [v[0] for v in views]
    for lo, hi in ((o.PRIMARY_ENTRY, o.PRIMARY_END), (o.BOOT, o.STAGE_SITE)):
        same = o.text(selected, lo, hi)
        o.need(all(o.text(b, lo, hi) == same for b in (reader, stage)),
               f'Checked loader views disagree in CODE [{lo:#x},{hi:#x})')
    o.check_sites(selected)
    site, entry = o.STAGE_SITE, o.STAGE_ENTRY
    o.need(all(o.text(b, site, site+4) == bytes.fromhex('174b8fba') for b in (selected, reader)),
           'Missing native secondary entry')
    end = entry + meta['body_bytes']
    o.need(o.jal(site, o.text(stage, site, site+4), 0) == entry and
           digest(o.text(stage, entry, end)) == meta['body_sha256'], 'Wrong source-stage detour/body')
    gates = {}
    for pc in (o.START_GATE, o.OUTER_GATE):
        rows = [row for row in hooks if row['site'] == pc]
        o.need(len(rows) == 1, f'Expected one selected detour manifest row for {pc:#x}')
        word = o.text(selected, pc, pc+4)
        target = o.jal(pc, word, 0)
        o.need((target, word.hex()) == (rows[0]['target'], rows[0]['after']) and
               not intersects(target, 12, ((site, 4), (entry, end-entry))), 'Changed gate detour')
        prefix = o.text(selected, target, target+12)
        o.need(all(o.text(b, target, target+12) == prefix for b in (reader, stage)), 'Changed gate prefix')
        gates[pc] = target
    return gates


class Machine:
    def __init__(self, pair, protected):
        import unicorn as uc
        from unicorn import riscv_const as rv

        self.uc = uc
        self.u = uc.Uc(uc.UC_ARCH_RISCV, uc.UC_MODE_RISCV32)
        self.regs = tuple(getattr(rv, f'UC_RISCV_REG_X{i}') for i in range(32))
        self.pc = rv.UC_RISCV_REG_PC
        self.protected = protected
        self.code, data = pair
        self.ram = []
        self.sealed = []
        self.map(o.CODE, len(self.code), self.code)
        self.u.mem_protect(o.CODE, self.round_page(len(self.code)), uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        self.map(o.DATA, len(data), data, seal=True)
        self.map(STACK, STACK_SIZE, scratch=True)
        self.gate_snapshot = self.protected_bytes()

    @staticmethod
    def round_page(n):
        return (n + PAGE - 1) & -PAGE

    def map(self, addr, size, initial=b'', *, scratch=False, seal=False):
        o.need(size > 0 and addr % PAGE == 0 and len(initial) <= size, 'Invalid fixture mapping')
        pages = self.round_page(size)
        o.need(not scratch or not intersects(addr, pages, self.protected), 'Scratch overlaps gate/READY')
        self.u.mem_map(addr, pages, self.uc.UC_PROT_READ | self.uc.UC_PROT_WRITE)
        if initial:  # initial loader bytes, not a seed edit to protected cells
            self.u.mem_write(addr, initial)
        if addr != o.CODE:
            self.ram.append((addr, size))
        if seal:
            self.sealed.append((addr, pages))

    def seed(self, addr, blob):
        o.need(not intersects(addr, len(blob), self.protected) and
               any(a <= addr < addr + len(blob) <= a+n for a, n in self.ram), 'Unsafe fixture seed')
        self.u.mem_write(addr, blob)

    def read(self, addr, size):
        return bytes(self.u.mem_read(addr, size))

    def word(self, addr, size=4):
        return int.from_bytes(self.read(addr, size), 'little')

    def protected_bytes(self):
        # If coordinator state is outside published DATA it stays unmapped, not synthesized.
        return tuple(self.read(a, n) if any(b <= a and a+n <= b+m for b, m in self.ram) else None
                     for a, n in self.protected)

    def prime(self, *, worker=False, a0=None, work=0xa5a5a5a5):
        frame = bytearray(0xa5 ^ i for i in range(o.FRAME))
        frame[o.WORK:o.WORK+4] = work.to_bytes(4, 'little')
        self.seed(SP-0x100, b'\xd5' * 0x100 + frame)
        vals = dict(o.LIVE) if worker else {}
        vals[2] = SP
        if a0 is not None:
            vals[10] = a0
        for i in range(1, 32):
            self.u.reg_write(self.regs[i], vals.get(i, 0x51000000 + i))

    def empty_rings(self, feature):
        self.seed(o.FEATURE_CELL, bytes([feature]))
        for ring, cursor, cell in zip(RINGS, o.CURSORS, o.BASE_CELLS, strict=True):
            image = bytearray((b'\xff' * 4 + bytes(8)) * o.SLOTS)
            image[ring.owner_byte - ring.base] = ring.flags
            self.map(ring.base, len(image), bytes(image), scratch=True, seal=True)
            self.seed(cursor, ring.head.to_bytes(2, 'little'))
            self.seed(cell, ring.base.to_bytes(4, 'little'))

    def capture(self, path, limit):
        u, uc = self.u, self.uc
        steps, accesses, violations = [], [], []
        expected_end = path[-1]
        for a, n in self.sealed:
            u.mem_protect(a, n, uc.UC_PROT_READ)
        o.need(self.protected_bytes() == self.gate_snapshot, 'A fixture seed changed gate/READY')
        ram = [(a, self.read(a, n)) for a, n in self.ram if a != STACK]
        frame = self.read(SP, o.FRAME)

        def abort(message):
            violations.append(message)
            u.emu_stop()

        def step(vm, pc, _size, _ctx):
            j = len(steps)
            if j >= len(path) or pc != path[j]:
                abort(f'Unexpected instruction {pc:#x}, expected {path[j]:#x}' if j < len(path)
                      else f'Instruction past cut at {pc:#x}')
                return
            # Get width from immutable mapped RV32IMC bytes; do not infer it from PC deltas.
            half = self.read(pc, 2)
            raw = self.read(pc, 4) if half[0] & 3 == 3 else half
            x = tuple(vm.reg_read(reg) & 0xffffffff for reg in self.regs)
            steps.append(o.Step(pc, raw, x, self.word(SP + o.WORK)))
            if j == len(path)-1:
                vm.emu_stop()  # endpoint is observed but not executed

        def mem(vm, op, addr, n, value, _ctx):
            pc = vm.reg_read(self.pc)
            if op == uc.UC_MEM_WRITE:
                if intersects(addr, n, self.protected) or not (STACK <= addr < addr+n <= STACK+STACK_SIZE):
                    abort(f'Prohibited guest write at {pc:#x} to {addr:#x}+{n}')
                    return
                accesses.append(o.Access(pc, 'w', addr, n, value & ((1 << (n*8))-1)))
            else:
                accesses.append(o.Access(pc, 'r', addr, n, self.word(addr, n)))

        hs = u.hook_add(uc.UC_HOOK_CODE, step)
        hm = u.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, mem)
        try:
            u.emu_start(path[0], 0, count=limit)
        except uc.UcError as ex:
            violations.append(str(ex))
        finally:
            u.hook_del(hm)
            u.hook_del(hs)
        pc = u.reg_read(self.pc)
        o.need(self.protected_bytes() == self.gate_snapshot and
               all(self.read(a, len(image)) == image for a, image in ram), 'Gate/READY, DATA or ring changed')
        if violations or len(steps) != len(path) or pc != expected_end:
            pcs = [s.pc for s in steps]
            edges = tuple(zip(pcs, pcs[1:]))
            pending = [hex(site) for site in o.PRIMARY_SITES if (site, o.PRIMARY_ENTRY) in edges
                       and (o.PRIMARY_RET, site+4) not in edges]
            raise o.Mismatch(f'Unqualified cut {path[0]:#x} at {pc:#x}: '
                             f'{violations or "instruction budget / endpoint not reached"}; '
                             f'primary entries without observed return: {pending}')
        return o.Trace(tuple(steps), tuple(accesses), frame, self.read(SP, o.FRAME))


def route_trial(pair, protected, gate, target, limit):
    m = Machine(pair, protected)
    m.prime()
    t = m.capture(o.gate_path(gate, target), limit)
    before, jump, arrival = t.steps[0], t.steps[-2], t.steps[-1]
    x = arrival.x
    o.need(o.jal(gate, jump.raw, 0) == target and x == jump.x and x[1] == before.x[1],
           'Gate did not route through an unlinked native jump')
    if gate == o.START_GATE:
        o.need((x[2], x[12], x[13], x[14]) == (SP-o.FRAME, 0x3e904708, 0x3e9046f0, 3),
               'Wrong startup gate live-ins')
        frame = SP-o.FRAME
        expected = [o.Access(0x8400e3fe, 'w', frame+o.WORK, 4, 0)]
        expected += [o.Access(0x8400e400 + 2*i, 'w', frame+0x7c-4*i, 4, before.x[reg])
                     for i, reg in enumerate(o.SAVED)]
        expected.append(o.Access(0x8400e41a, 'w', frame+0x2f, 1, 0))
        o.need(t.mem == tuple(expected), 'Wrong startup frame accesses before gate detour')
    else:
        o.need((x[2], x[15]) == (SP, 0x3e9046f8) and not t.mem, 'Wrong outer gate live-ins')
    o.check_frame(t, before.work)
    return t


def exercise(pair, gates, protected, limit):
    routes = tuple(route_trial(pair, protected, gate, target, limit) for gate, target in gates.items())
    tx = []
    for lane in (0, 1):
        m = Machine(pair, protected)
        m.prime(worker=True, a0=W0 if lane else None)
        t = m.capture(o.TX_PATHS[lane], limit)
        o.check_tx(t, lane, W0)
        tx.append(t)
    caller = []
    for feature, seed0, seed1 in CASES:
        m = Machine(pair, protected)
        m.prime(worker=True, a0=seed1, work=seed0)
        m.empty_rings(feature)
        t = m.capture(o.caller_path(feature), limit)
        o.check_caller(t, feature, seed0, seed1, RINGS)
        caller.append(t)
    return routes, tuple(tx), tuple(caller)


def render(t):
    regs_at = {o.TX_ENTRY, *o.TX_SITES, o.TX0_NEXT, o.TX1_NEXT, 0x8400e4f0, 0x8400e4f2,
               0x8400e4f4, 0x8400e4fa, 0x8400e50a, *o.FEATURE_LOADS, *o.PRIMARY_SITES,
               o.PRIMARY_ENTRY, o.PRIMARY_RET, 0x8400a4e0, o.SECONDARY_GATE, t.steps[-1].pc}
    return dict(instructions=[[hex(s.pc), s.raw.hex()] for s in t.steps[:-1]],
                endpoint_not_executed=hex(t.steps[-1].pc),
                register_samples=[dict(pc=hex(s.pc), ra=hex(s.x[1]), sp=hex(s.x[2]), s5=hex(s.x[21]),
                                       a0=hex(s.x[10]), a4=hex(s.x[14]), a5=hex(s.x[15]),
                                       work_sp_30=hex(s.work)) for s in t.steps if s.pc in regs_at],
                data_accesses=[[hex(e.pc), e.op, hex(e.addr), e.width, hex(e.value)] for e in t.mem])


def run(cache=None, limit=1024):
    """Run both pinned views and return a JSON-serializable evidence record."""
    import stage_views
    from reader_build import get, parent
    from emulation_layout import STATE

    o.need(limit > 0, 'Instruction limit must be positive')
    views, receipt = stage_views.check(stage_views.inputs(cache))
    gates = identify(views, receipt['build'], get(parent.i['RAW'] / 'manifest.json')['hooks'])
    protected = (*GATE_CELLS, (STATE, 4), (STATE+20+4*3, 4))
    observations = []
    pins = {}
    for name, i in (('selected', 0), ('source_stage', 2)):
        try:
            observations.append(exercise(views[i], gates, protected, limit))
        except o.Mismatch as ex:
            raise o.Mismatch(f'{name}: {ex}') from ex
        pins[name] = dict(zip(('code_sha256', 'published_data_sha256'), map(digest, views[i]), strict=True))
    o.need(observations[0] == observations[1], 'Native observations differ between checked views')
    routes, tx, caller = observations[0]
    return dict(checked_loader_views=pins, observations_identical=True, physical=False, cold_admission_tested=False,
                gate_scope='Worker-entry/outer-poll routing only, no gate bodies or admission state edits',
                gate_routes=[dict(site=hex(site), trace=render(t)) for site, t in zip(gates, routes, strict=True)],
                ordinary_tx_scope='Two independent entry arrivals at f638; no TX body or TX return executed',
                ordinary_tx=[dict(site=hex(site), lane=i, seeded_prior_result=hex(W0) if i else None,
                                  trace=render(t)) for i, (site, t) in enumerate(zip(o.TX_SITES, tx, strict=True))],
                caller_scope='Isolated e4ee needs seeded a0/TX1 word and [sp+0x30]/TX0 word; ends before e514 load',
                primary_cases=[dict(feature=feature, seeded_tx0_word=hex(w0), seeded_tx1_word=hex(w1),
                                    work_at_e514=hex(t.steps[-1].work), trace=render(t),
                                    primary_returns=[dict(site=hex(site), argument_lane=lane,
                                                          target=hex(o.PRIMARY_ENTRY), ret=hex(o.PRIMARY_RET),
                                                          continuation=hex(site+4), status='native return (void)',
                                                          head=RINGS[lane].head,
                                                          owner_byte=hex(RINGS[lane].owner_byte))
                                                     for lane, site in enumerate(o.PRIMARY_SITES) if feature == 1])
                               for (feature, w0, w1), t in zip(CASES, caller, strict=True)],
                secondary=dict(feature_pc=hex(o.SECONDARY_GATE), site=hex(o.STAGE_SITE),
                               source_stage_target=hex(o.STAGE_ENTRY), exercised=False))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cache', help='stage_views cache root containing selected/, reader/, consumer/')
    p.add_argument('--limit', type=int, default=1024, help='maximum instructions per independent cut')
    args = p.parse_args()
    try:
        result = run(args.cache, args.limit)
    except o.Mismatch as ex:
        p.exit(1, f'primary caller probe: {ex}\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
