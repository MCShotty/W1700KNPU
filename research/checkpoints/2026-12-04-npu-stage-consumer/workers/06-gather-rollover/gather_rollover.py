#!/usr/bin/env python3
"""Offline RV32 gather verifier. Default: four held misses at budget 0xffff.

CLI: put the coordinator's stage_build on PYTHONPATH; run this file with
--case held|late|timeout|edge|full. Edge/full are opt-in long runs. The callable
verify_native takes trusted native CODE bytes; it does not use firmware DATA.
Only the admitted staging slice is entered. No loader/gate or delivery verdict.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic

PAGE = 4096
CODE, DATA = 0x84000000, 0x3e900000
ENTRY, PROBE, COMPARE, JOIN = 0x8400e51e, 0x8400e5a0, 0x8400e5dc, 0x8400e652
CODE_PAGE = ENTRY & -PAGE
STAT_PTR, BUDGET, CURSOR, FIFO_PTR = (0x3e901f18, 0x3e9021f0, 0x3e902a7a, 0x3e904594)
FIFO, STATS, STACK = 0x42500000, 0x42501000, 0x42502000  # synthetic RAM
SP = STACK + 0x800
HEAD, LAST = 127, 0
MAX = 0xffff
# (fixed u16 budget, expected real countdowns before the first stop, outcome)
CASES = {
    'held': (MAX, 4, 'held'),
    'late': (MAX, 4, 'post'),
    'timeout': (1, 2, 'timeout'),
    'edge': (MAX - 1, MAX, 'timeout'),
    'full': (MAX, MAX + 1, 'post'),
}
# Little-endian encodings from s3: cursor load, count initialization,
# nonlast advance/check, and the entire increment/delay/reload/branch sequence.
PINS = {
    ENTRY: struct.pack('<II', 0xba8f4b17, 0x55cb5b03),
    0x8400e53e: struct.pack('<HHH', 0x4501, 0x87da, 0x4d81),
    0x8400e590: struct.pack('<HIIHI', 0x8dba, 0xba8f4717, 0xc5e75703, 0x8ff5, 0x04a76263),
    0x8400e5c4: struct.pack('<HHHIHHHIII', 0x0505, 0x0542, 0x8141, 0x710b8713,
                            0x177d, 0xde3a, 0xff75, 0xba8f4717, 0xc1c75703, 0xfca772e3),
}


class Unverified(RuntimeError):
    """No native verdict (including timeout or an unexpected guest state)."""


def need(ok, why):
    if not ok:
        raise Unverified(why)


def budget_rule(miss16, budget):
    """Also used after accepting a nonlast: no reset and no increment."""
    need(0 <= miss16 <= MAX and 0 <= budget <= MAX, 'expected u16 operands')
    return miss16, miss16 <= budget


def miss_rule(previous, budget):
    """One unowned poll: truncate, execute delay, then compare the live budget."""
    need(0 <= previous <= MAX, 'expected u16 previous miss count')
    return budget_rule((previous + 1) & MAX, budget)


class GatherProof:
    """Online checker for probe/compare observations, not a source of evidence."""
    def __init__(self, budget, limit):
        self.budget, self.limit = budget, limit
        self.probes = self.delays = self.miss16 = 0
        self.again = True
        self.marks = {}

    def probe(self, a0, slot, accepted):
        if self.probes == 0:
            need((a0, slot, accepted) == (0, HEAD, 0), 'wrong native gather entry state')
        else:
            need(self.probes == self.delays + 1 and self.again, 'unexpected next probe')
            need((a0, slot, accepted) == (self.miss16, LAST, 1), 'wrong pending-last probe')
            if self.delays in self.marks:
                self.marks[self.delays]['backedge'] = True
        self.probes += 1
        return self.delays == self.limit

    def compare(self, a0, budget, slot, accepted):
        n = self.delays + 1
        expect, again = miss_rule(self.miss16, self.budget)
        need(n <= self.limit and self.probes == n + 1, 'unexpected delay/compare')
        need((a0, budget, slot, accepted) == (expect, self.budget, LAST, 1),
             f'wrong post-delay operands/state at miss {n}')
        self.delays, self.miss16, self.again = n, a0, again
        if n in (1, self.limit - 1, self.limit, MAX, MAX + 1):
            row = self.marks[n] = dict(a0=a0, budget=budget, backedge=False)
            return row
        return None

    def finish_first(self, at_probe):
        need(self.delays == self.limit and self.again == at_probe and
             self.probes == self.limit + 1 + int(at_probe), 'incomplete native prefix')


def _check_page(page):
    need(len(page) == PAGE, 'missing original worker CODE page')
    for pc, signature in PINS.items():
        off = pc - CODE_PAGE
        need(page[off:off + len(signature)] == signature, f'not native CODE at {pc:#x}')


def _seconds(case, seconds):
    need(case in CASES, 'unknown gather case')
    if seconds is None:
        seconds = 180 if case in ('edge', 'full') else 5
    need(1 <= seconds <= 300, 'seconds must be within [1, 300]')
    return seconds


def _run_page(page, case, seconds):
    import unicorn as uc
    from unicorn import riscv_const as rv

    _check_page(page)
    budget, limit, outcome = CASES[case]
    w = GatherProof(budget, limit)
    u = uc.Uc(uc.UC_ARCH_RISCV, uc.UC_MODE_RISCV32)
    R = [getattr(rv, f'UC_RISCV_REG_X{i}') for i in range(32)]
    ro = uc.UC_PROT_READ
    for addr, size in ((CODE_PAGE, PAGE), (DATA, 5 * PAGE), (FIFO, PAGE),
                       (STATS, PAGE), (STACK, PAGE)):
        u.mem_map(addr, size, ro | uc.UC_PROT_WRITE)
    u.mem_write(CODE_PAGE, page)
    u.mem_protect(CODE_PAGE, PAGE, ro | uc.UC_PROT_EXEC)

    def put(addr, value, size=4):
        u.mem_write(addr, value.to_bytes(size, 'little'))

    def rd(addr, size=4):
        return int.from_bytes(u.mem_read(addr, size), 'little')

    def reg(i):
        return u.reg_read(R[i])

    def pc():
        return u.reg_read(rv.UC_RISCV_REG_PC)

    # The two shapes/IDs/lengths are from s6. Pre-stage the last with owner=0.
    # The ring boundary at 127 makes the expected next probe unambiguous.
    ring = bytearray((b'\xff'*4 + bytes(5) + b'xyz') * 128)
    struct.pack_into('<IHHB', ring, 12 * HEAD, 7, 1800, 984, 0x45)
    struct.pack_into('<IHHB', ring, 12 * LAST, 13, 1800, 816, 0x4a)
    u.mem_write(FIFO, bytes(ring))
    for addr, value, size in ((FIFO_PTR, FIFO, 4), (STAT_PTR, STATS, 4),
                              (CURSOR, HEAD, 2), (BUDGET, budget, 2)):
        put(addr, value, size)
    u.mem_protect(DATA, 5 * PAGE, ro)
    u.mem_protect(FIFO, PAGE, ro)
    u.mem_write(SP, b'\xa5' * 0x80)  # worker frame, not a gather miss seed
    for i, value in ((2, SP), (20, FIFO_PTR), (23, 0x2000), (26, STAT_PTR)):
        u.reg_write(R[i], value)

    def snapshot(kind):
        valid, timed = int(kind == 'valid'), int(kind == 'timeout')
        words = {0x9c: 1 + w.delays + valid, 0xa0: 1 + valid,
                 0xa4: valid, 0xa8: valid, 0xb8: timed}
        expected = bytearray(0xc4)  # fresh stats RAM; all other words stay zero
        for off, x in words.items():
            struct.pack_into('<I', expected, off, x)
        have = bytes(u.mem_read(STATS, len(expected)))
        need(have == expected, f'unexpected {kind} gather statistics at {pc():#x}')
        need(bytes(u.mem_read(FIFO, len(ring))) == ring and rd(CURSOR, 2) == HEAD and
             rd(BUDGET, 2) == budget and reg(2) == SP, 'unexpected state change')
        need(reg(27) == 1 + valid, 'wrong accepted prefix')
        if kind == 'held':
            need((reg(10), reg(15)) == (w.miss16, LAST), 'probe stop moved')
        else:
            need(reg(18) == valid, 'wrong disposition at pre-retirement join')
        return dict(pc=hex(pc()), accepted=reg(27), owner_last=rd(FIFO + 12 * LAST + 8, 1) & 1,
                    cursor=rd(CURSOR, 2), stats={hex(off): x for off, x in words.items()})

    def observe_probe():
        if w.probe(reg(10), reg(15), reg(27)):
            u.emu_stop()  # stop before this probe executes

    def observe_compare():
        row = w.compare(reg(10), reg(14), reg(15), reg(27))
        if row is not None:
            row.update(probe_stat=rd(STATS + 0x9c), countdown_left=rd(SP + 0x3c))
            need(reg(13) == FIFO + LAST * 12 and row['probe_stat'] == 1 + w.delays
                 and row['countdown_left'] == 0, 'wrong sampled poll/countdown state')

    errors = []

    def hook(addr, observe):
        def callback(vm, _addr, _size, _data):
            try:
                observe()
            except Exception as err:
                errors.append(err)
                vm.emu_stop()
        return u.hook_add(uc.UC_HOOK_CODE, callback, begin=addr, end=addr)

    ph = hook(PROBE, observe_probe)
    hook(COMPARE, observe_compare)
    deadline = monotonic() + seconds

    def run(begin):
        us = int((deadline - monotonic()) * 1_000_000)
        need(us > 0, 'emulator deadline exhausted')
        try:
            u.emu_start(begin, JOIN, timeout=us)  # no instruction-count or delay-body hook
        except uc.UcError as err:
            raise Unverified(f'RV32 fault at {pc():#x}: {err}') from err
        if errors:
            raise errors[0]
        need(not u.query(uc.UC_QUERY_TIMEOUT) and monotonic() <= deadline,
             f'emulator deadline at {pc():#x}')
        return pc()

    held = outcome != 'timeout'
    stop = run(ENTRY)
    need(stop == (PROBE if held else JOIN), f'unexpected stop at {stop:#x}')
    w.finish_first(held)
    before = snapshot('held' if held else 'timeout')
    if case == 'full':
        need(all(w.marks[n]['a0'] == (n & MAX) and w.marks[n]['backedge']
                 for n in (MAX, MAX + 1)), 'no observed 0xffff -> 0x0000 backedge pair')

    after = None
    if outcome == 'post':
        # Synthetic producer's final byte store, with the CPU stopped. Resume
        # at precisely the same observed PC; not a jump past a probe or delay.
        off = 12 * LAST + 8
        ring[off] |= 1
        u.mem_protect(FIFO, PAGE, ro | uc.UC_PROT_WRITE)
        put(FIFO + off, ring[off], 1)
        u.mem_protect(FIFO, PAGE, ro)
        u.hook_del(ph)  # do not count the same pre-instruction probe twice
        need(run(stop) == JOIN, 'posted last did not reach the gather join')
        after = snapshot('valid')

    kind = ('native-full-wrap' if case == 'full' else
            {'held': 'native-bounded-held', 'post': 'native-bounded-late-last',
             'timeout': 'native-gather-timeout'}[outcome])
    return dict(kind=kind, case=case, budget=budget, completed_delays=w.delays,
                compare_pc=hex(COMPARE), probe_pc=hex(PROBE), samples=w.marks,
                first_stop=before, after_post=after, ram='synthetic')


def verify_native(code, *, case='held', seconds=None):
    """Verify a trusted native CODE image. Return observations or raise Unverified."""
    seconds = _seconds(case, seconds)
    offset = CODE_PAGE - CODE
    page = bytes(code[offset:offset + PAGE])
    _check_page(page)
    # Bound the emulator independently of its internal timer. Only one page
    # enters the child, which has constant-size mappings and sparse output.
    try:
        p = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()),
                            '--_uc-child', case, str(seconds)], input=page,
                           capture_output=True, timeout=seconds + 5)
    except subprocess.TimeoutExpired as err:
        raise Unverified('emulator wall limit; no native verdict') from err
    need(p.returncode == 0, p.stderr.decode(errors='replace').strip() or
         f'emulator child exited {p.returncode}')
    result = json.loads(p.stdout)
    result.update(code_sha256=hashlib.sha256(code).hexdigest(),
                  mapped_page_sha256=hashlib.sha256(page).hexdigest())
    return result


def main():
    args = sys.argv[1:]
    if len(args) == 3 and args[0] == '--_uc-child':
        case, seconds = args[1], _seconds(args[1], float(args[2]))
        result = _run_page(sys.stdin.buffer.read(PAGE + 1), case, seconds)
    else:
        ap = argparse.ArgumentParser(description=__doc__)
        ap.add_argument('--case', choices=CASES, default='held')
        ap.add_argument('--seconds', type=float, help='emulator deadline; default 5s (180s for edge/full)')
        options = ap.parse_args(args)
        sys.dont_write_bytecode = True
        from stage_build import build
        with TemporaryDirectory(prefix='rv32-gather-') as tmp:
            selected, reader, _, _ = build(Path(tmp))
            span = slice(ENTRY - CODE, 0xe7f0)
            need(reader[0][span] == selected[0][span], 'reader differs from selected native staging slice')
            result = verify_native(reader[0], case=options.case, seconds=options.seconds)
        result['code_source'] = 'stage_build.build: reader_raw.CODE (same slice as selected_raw.CODE)'
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(f'unverified: {exc}', file=sys.stderr)
        sys.exit(1)
