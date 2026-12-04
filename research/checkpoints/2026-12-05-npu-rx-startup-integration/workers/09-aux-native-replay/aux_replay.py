"""Direct-call auxiliary service differential. No device, IRQ or startup path."""
import argparse
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
from unicorn import (
    Uc, UcError, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_HOOK_INTR,
    UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ, UC_MEM_WRITE,
    UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC,
)
from unicorn import riscv_const as reg

from aux_cases import (
    ACK, ALT, BASE, CASES, COMMON, COUNT, DATA, DISPATCH, ENTRY, ENTRY_A0, GP,
    INDEX, LOCK, PUSH, REGIONS, SEED, STATS, STATUS, TOTAL, UNLOCK,
    call, leaf, r, ret, w,
)

# Observed candidate CODE pins (s1: experimental W18; s9: build.code).
CODE_PINS = (
    '27be42175bf845f0580f2897176a6b0712eed65ff91200ee1f42e5ec44ee701c',
    '5dcbef257985527494e65fee8f727839fdb00af6018dbaa597d71259e82cedf2',
)
SYMBOL = 'w19_aux_service_8f6e'
MAX_CODE, MAX_OBJECT, MAX_TEXT = 0x2000000, 0x200000, 0x10000
NATIVE = (ENTRY, 0x84009036)  # room for ret at 0x84009032, either encoding
HELPERS = {PUSH: (PUSH, 0x84004d80), DISPATCH: (DISPATCH, 0x8400b0a6)}
# Caller instruction PCs, not guessed from the decompiler.
NATIVE_SITES = {PUSH: (0x84008fae, 0x84009008), DISPATCH: (0x84008ff4,)}
LEAVES = {LOCK: (PUSH, 0x84004d1e, 1), UNLOCK: (PUSH, 0x84004d7c, 1),
          COMMON: (DISPATCH, 0x8400b0a4, 6)}
TAIL = {PUSH: UNLOCK, DISPATCH: COMMON}
ARGC = {PUSH: 1, DISPATCH: 3}

PAGE, STACK, STOP = 0x1000, 0x47100000, 0x47300000
STACK_TOP = STACK + 0xfb0
MMIO = COUNT & -PAGE
RX, RW = UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE
RET = b'\x67\x80\x00\x00'  # synthetic jalr x0, 0(ra), not copied from CODE
BUDGET = 4096
X = [getattr(reg, 'UC_RISCV_REG_X'+str(i)) for i in range(32)]
PC = reg.UC_RISCV_REG_PC
SAVED = (2, 3, 4, 8, 9, *range(18, 28))
CLOBBER = (5, 6, 7, *range(11, 18), *range(28, 32))
CANARY = bytes((i*73 + 0x35) & 255 for i in range(256))
STATE = (('index', INDEX, 2), ('total', TOTAL, 4),
         ('stat_04', STATS+4, 4), ('stat_08', STATS+8, 4),
         ('stat_0c', STATS+12, 4), ('stat_18', STATS+24, 4))


class Refusal(ValueError):
    """Unsupported artifact, execution or fixture observation."""


def need(ok, why):
    if not ok:
        raise Refusal(why)


def digest_gate(blob, pins, limit, label):
    need(type(blob) is bytes and 0 < len(blob) <= limit, f'{label}: invalid byte length/type')
    need(not isinstance(pins, str), f'{label}: provide a SHA-256 allowlist, not a string')
    try:
        pins = tuple(pins)
    except TypeError:
        raise Refusal(f'{label}: missing SHA-256 allowlist') from None
    need(pins and all(isinstance(s, str) and re.fullmatch(r'[0-9a-f]{64}', s) for s in pins),
         f'{label}: expected nonempty lowercase whole-file SHA-256 allowlist')
    d = sha256(blob).hexdigest()
    need(d in pins, f'{label}: whole-file SHA-256 not allowed')
    return d


def _elf(blob):
    e = ELFFile(BytesIO(blob))
    need((e.elfclass, e.little_endian, e['e_machine']) == (32, True, 'EM_RISCV')
         and e['e_flags'] & ~1 == 0, 'worker: expected little-endian RV32 ILP32 ELF')
    need(0 < e.num_sections() <= 128 and e.num_segments() <= 16,
         'worker: unsupported ELF table sizes')
    return e


def _linked_object(blob, linker):
    """Optional trusted local linker step, only after the caller's .o pin passed."""
    need(linker is not None and Path(linker).is_absolute(),
         'worker ET_REL: provide an absolute trusted --linker path or link offline')
    script = Path(__file__).resolve().with_name('aux_layout.ld')
    try:
        with TemporaryDirectory(prefix='w19-aux-') as tmp:
            obj, out = Path(tmp)/'worker.o', Path(tmp)/'worker.elf'
            obj.write_bytes(blob)
            subprocess.run([str(linker), '-m', 'elf32lriscv', '--no-relax', '--build-id=none',
                            '--no-undefined', '--fatal-warnings', '-T', str(script),
                            '-o', str(out), str(obj)], cwd=tmp,
                           env={'PATH': os.defpath, 'LC_ALL': 'C'}, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=20, check=True)
            return _local_bytes(out, MAX_OBJECT)
    except (OSError, subprocess.SubprocessError):
        raise Refusal('worker ET_REL: local link failed') from None


def _worker_text(blob, linker):
    try:
        e = _elf(blob)
        if e['e_type'] == 'ET_REL':
            need(e['e_entry'] == 0 and e.num_segments() == 0, 'worker: malformed ET_REL header')
            blob = _linked_object(blob, linker)
            e = _elf(blob)
        need(e['e_type'] == 'ET_EXEC', 'worker: expected an ET_EXEC or linkable ET_REL')
        need(not any(p['p_type'] in ('PT_DYNAMIC', 'PT_INTERP', 'PT_TLS') for p in e.iter_segments()),
             'worker: dynamic, interpreter or TLS segment')
        sections = list(e.iter_sections())
        need(not any(s['sh_type'] in ('SHT_REL', 'SHT_RELA', 'SHT_RELR', 'SHT_DYNAMIC')
                     for s in sections), 'worker: unresolved/link-time sections in ET_EXEC')
        alloc = [(i, s) for i, s in enumerate(sections) if s['sh_flags'] & 2 and s['sh_size']]
        need(len(alloc) == 1, 'worker: expected just one nonempty allocated section')
        i, text = alloc[0]
        size = text['sh_size']
        need(text.name == '.text' and text['sh_type'] == 'SHT_PROGBITS' and
             text['sh_flags'] == 6 and text['sh_addr'] == ALT and
             2 <= size <= MAX_TEXT and size % 2 == 0 and
             text['sh_offset'] + size <= len(blob), 'worker: unsupported .text layout')
        syms = e.get_section_by_name('.symtab')
        need(syms is not None and syms['sh_type'] == 'SHT_SYMTAB' and
             0 < syms.num_symbols() <= 2048, 'worker: missing or unsupported .symtab')
        hits = syms.get_symbol_by_name(SYMBOL) or []
        need(len(hits) == 1, f'worker: expected exactly one {SYMBOL}')
        s = hits[0]
        start, n = s['st_value'], s['st_size']
        need(s['st_info']['type'] == 'STT_FUNC' and s['st_info']['bind'] == 'STB_GLOBAL' and
             s['st_shndx'] == i and ALT <= start and start % 2 == 0 and
             n >= 2 and n % 2 == 0 and start + n <= ALT + size and e['e_entry'] == start,
             'worker: unsupported service symbol or entry')
        body = text.data()
        need(len(body) == size, 'worker: truncated .text')
        return body, start, sha256(blob).hexdigest()
    except Refusal:
        raise
    except Exception:
        # Decoding only; do not return parser diagnostics containing artifact bytes.
        raise Refusal('worker: malformed ELF') from None


def _pages(a, n):
    return range(a & -PAGE, a + n, PAGE)


def _inside(span, a, n):
    return span[0] <= a and a+n <= span[1]


def _seed_regions(u, case):
    expected = {}
    for base, size, writable in REGIONS:
        u.mem_map(base, size, RW if writable else UC_PROT_READ)
        expected[base] = bytearray(CANARY * (size // len(CANARY)))

    def patch(entries):
        for a, n, v in entries:
            base = next(b for b, buf in expected.items() if b <= a and a+n <= b+len(buf))
            expected[base][a-base:a-base+n] = v.to_bytes(n, 'little')

    patch(SEED + case.seed)
    for base, buf in expected.items():
        u.mem_write(base, bytes(buf))
    patch(case.final)
    return expected


@dataclass(frozen=True)
class Outcome:
    events: tuple
    a0: int
    state: tuple


class Probe:
    """A clean VM for one image and one already-selected fixture."""
    def __init__(self, code, case, worker=None):
        self.case = case
        self.u = u = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        self.native = worker is None
        self.main = NATIVE if self.native else (ALT, ALT+len(worker[0]))
        self.entry = ENTRY if self.native else worker[1]
        spans = list(HELPERS.values()) + ([NATIVE] if self.native else [])
        images = [(a, code[a-BASE:b-BASE]) for a, b in spans]
        if not self.native:
            images.append((ALT, worker[0]))
        images += [(a, RET) for a in LEAVES]
        for page in sorted({p for a, buf in images for p in _pages(a, len(buf))}):
            u.mem_map(page, PAGE, RX)
        for a, buf in images:
            u.mem_write(a, buf)
        u.mem_map(STOP, PAGE, RX)
        u.mem_map(STACK, PAGE, RW)
        u.mem_map(MMIO, PAGE, RW)
        self.expected_memory = _seed_regions(u, case)
        self.events = []
        self.error = None
        self.rd_index = self.leaf_index = 0
        self.last = self.frame = self.leaf_resume = None
        for i in range(1, 32):
            u.reg_write(X[i], 0x53102200 + 13*i)
        for i, v in ((1, STOP), (2, STACK_TOP), (3, GP), (10, ENTRY_A0)):
            u.reg_write(X[i], v)
        self.saved = self._abi()
        u.hook_add(UC_HOOK_CODE, self._guard(self._step))
        u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self._guard(self._memory))
        u.hook_add(UC_HOOK_INTR, self._guard(self._trap))

    def _x(self, i):
        return self.u.reg_read(X[i]) & 0xffffffff

    def _abi(self):
        return tuple(self._x(i) for i in SAVED)

    def _args(self, n):
        return tuple(self._x(i) for i in range(10, 10+n))

    def _guard(self, fn):
        def hook(u, *args):
            if self.error is None:
                try:
                    fn(*args[:-1])  # Unicorn's final argument is user_data
                except Refusal as exc:
                    self.error = exc
                    u.emu_stop()
        return hook

    def _trap(self, number):
        raise Refusal(f'unexpected guest trap {number}')

    def _emit(self, got):
        i = len(self.events)
        expected = self.case.trace
        want = expected[i] if i < len(expected) else '<end>'
        need(want == got, f'event {i}: expected {want!r}, got {got!r}')
        self.events.append(got)

    def _memory(self, op, a, n, v):
        need(n in (1, 2, 4) and a % n == 0, f'unexpected access alignment/width at {a:#x}/{n}')
        if STACK <= a < STACK+PAGE:
            need(max(STACK, self._x(2)) <= a and a+n <= STACK_TOP, 'out-of-frame stack access')
            return  # internal ABI spills are not part of the external trace
        if MMIO <= a < MMIO+PAGE:
            if op == UC_MEM_READ:
                i = self.rd_index
                need(n == 4, f'scripted read must be a word at {a:#x}/{n}')
                need(i < len(self.case.reads), f'scripted read exhausted at {a:#x}')
                address, value = self.case.reads[i]
                need(a == address, f'scripted read {i}: expected {address:#x}, got {a:#x}')
                self._emit(r(a, value))
                self.rd_index += 1
                # Host injects only the scheduled value, before this guest load.
                self.u.mem_write(a, value.to_bytes(4, 'little'))
            else:
                need(op == UC_MEM_WRITE and (a, n, v) == (STATUS, 4, ACK),
                     f'unexpected synthetic MMIO store at {a:#x}/{n}')
                self._emit(w(a, v))
            return
        need(any(b <= a and a+n <= b+s and (op == UC_MEM_READ or writable)
                 for b, s, writable in REGIONS), f'unexpected data access at {a:#x}/{n}')
        if op == UC_MEM_READ:
            self._emit(r(a, self._peek(a, n), n))
        else:
            need(op == UC_MEM_WRITE, 'unknown data operation')
            self._emit(w(a, v & ((1 << (8*n))-1), n))

    def _step(self, pc, n):
        need(n in (2, 4) and pc % 2 == 0, f'unexpected instruction size/address at {pc:#x}')
        prev, prev_n = self.last if self.last is not None else (0, 0)
        if self.leaf_resume is not None:
            need((pc, self._x(10)) == self.leaf_resume, 'lower boundary did not return normally')
            self.leaf_resume = None
        if self.frame is not None and pc == self.frame[1]:
            helper, _, saved = self.frame
            need(prev == TAIL[helper] and saved == self._abi(), 'helper return or ABI mismatch')
            self._emit(ret(helper, self._x(10)))
            self.frame = None
        if pc in HELPERS:
            ra, sp = self._x(1), self._x(2)
            need(self.frame is None and _inside(self.main, prev, prev_n) and
                 _inside(self.main, ra, 2) and ra == prev+prev_n and
                 STACK <= sp <= STACK_TOP and sp % 16 == 0,
                 'unexpected ordinary helper entry')
            need(not self.native or prev in NATIVE_SITES[pc], 'unexpected native caller PC')
            self._emit(call(pc, *self._args(ARGC[pc])))
            self.frame = (pc, ra, self._abi())
        if pc in LEAVES:
            owner, site, argc = LEAVES[pc]
            need(self.frame is not None and self.frame[0] == owner and prev == site,
                 'unexpected lower boundary entry')
            ra = self._x(1)
            need(ra == (0x84004d22 if pc == LOCK else self.frame[1]), 'unexpected lower boundary ra')
            i = self.leaf_index
            need(i < len(self.case.returns) and self.case.returns[i][0] == pc,
                 f'unscripted lower boundary at {pc:#x}')
            result = self.case.returns[i][1]
            self._emit(leaf(pc, result, *self._args(argc)))
            self.leaf_index += 1
            for x in CLOBBER:
                self.u.reg_write(X[x], 0x6b040000 + 0x100*i + x)
            self.u.reg_write(X[10], result)
            self.leaf_resume = (ra, result)
            # Only the synthetic ret instruction will execute at this address.
        else:
            span = HELPERS[self.frame[0]] if self.frame is not None else self.main
            need(_inside(span, pc, n), f'execution outside the ordinary routine at {pc:#x}')
            if self.frame is None and self.native:
                need(pc <= 0x84009032, 'execution past the native return')
        self.last = (pc, n)

    def _peek(self, a, n):
        return int.from_bytes(self.u.mem_read(a, n), 'little')

    def run(self):
        u = self.u
        try:
            u.emu_start(self.entry, STOP, count=BUDGET)
        except UcError as exc:
            if self.error is None:
                raise Refusal(f'guest emulator fault at {u.reg_read(PC):#x}: {exc}') from None
        if self.error is not None:
            raise self.error
        need(u.reg_read(PC) == STOP and self.last is not None and
             self.frame is None and self.leaf_resume is None, 'no normal return within budget')
        a, n = self.last
        need(_inside(self.main, a, n) and bytes(u.mem_read(a, n)) in (RET, b'\x82\x80') and
             self._x(1) == STOP and self._abi() == self.saved, 'service return instruction or ABI mismatch')
        need(self.rd_index == len(self.case.reads), 'unconsumed scripted reads')
        need(self.leaf_index == len(self.case.returns), 'unconsumed lower-boundary returns')
        need(len(self.events) == len(self.case.trace), 'incomplete ordered trace')
        a0 = self._x(10)
        need(a0 == self.case.a0, f'service return a0: expected {self.case.a0:#x}, got {a0:#x}')
        for b, expected in self.expected_memory.items():
            need(u.mem_read(b, len(expected)) == expected, f'final fixture image mismatch at {b:#x}')
        return Outcome(tuple(self.events), a0, tuple((label, self._peek(a, n)) for label, a, n in STATE))


def compare(code, worker_object, *, worker_pins, code_pins=CODE_PINS, cases=None, linker=None):
    """Compare immutable whole-file bytes. `pins` must originate in trusted review.

    `worker_object` is a linked ELF, or a .o with an explicit trusted local ld.lld.
    `cases` selects names from the fixed isolated suite; no arbitrary guest inputs.
    """
    cd = digest_gate(code, code_pins, MAX_CODE, 'CODE')
    wd = digest_gate(worker_object, worker_pins, MAX_OBJECT, 'worker')
    need(len(code) >= max(b for _, b in HELPERS.values())-BASE, 'CODE: native ranges truncated')
    worker = _worker_text(worker_object, linker)
    names = {c.name: c for c in CASES}
    if cases is None:
        selected = CASES
    else:
        need(not isinstance(cases, str), 'provide a sequence of fixture names')
        keys = tuple(cases)
        need(keys and all(isinstance(k, str) and k in names for k in keys) and
             len(set(keys)) == len(keys), 'unknown, empty or repeated fixture selection')
        selected = tuple(names[k] for k in keys)
    rows = []
    for c in selected:
        results = []
        for side, image in (('native', None), ('worker', worker)):
            try:
                results.append(Probe(code, c, image).run())
            except (Refusal, UcError) as exc:
                raise Refusal(f'{c.name}/{side}: {exc}') from None
        n, s = results
        need(n == s, f'{c.name}: native/worker observations differ')
        rows.append(dict(case=c.name, entry_a0=ENTRY_A0, a0=n.a0, counters=dict(n.state),
                         status_stores=sum(e[:2] == ('w', STATUS) for e in n.events),
                         ordered_events=n.events))
    return dict(code_sha256=cd, worker_input_sha256=wd, linked_elf_sha256=worker[2],
                native_entry=ENTRY, worker_entry=worker[1], cases=rows,
                directly_invoked=True, hardware_contact=False, irq_synthesized=False,
                external_irq_delivery_tested=False)


def _local_bytes(path, limit):
    # Do not open devices, pipes, symlinks or growing/oversize input files.
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit, 'expected a bounded regular local file')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        opened = os.fstat(f.fileno())
        need(stat.S_ISREG(opened.st_mode) and (opened.st_dev, opened.st_ino) == (st.st_dev, st.st_ino),
             'local input changed while opening')
        data = f.read(limit+1)
    need(len(data) == st.st_size, 'local input size changed')
    return data


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--code', type=Path, required=True, help='raw CODE at guest base 0x84000000')
    p.add_argument('--worker', type=Path, required=True, help='standalone ELF or pinned .o')
    p.add_argument('--code-sha256', action='append', help='approved CODE pin; overrides built-in list')
    p.add_argument('--worker-sha256', action='append', required=True, help='approved worker file pin')
    p.add_argument('--linker', type=Path, help='absolute path to trusted local ld.lld (for .o)')
    p.add_argument('--case', choices=[c.name for c in CASES], action='append')
    a = p.parse_args()
    try:
        result = compare(_local_bytes(a.code, MAX_CODE), _local_bytes(a.worker, MAX_OBJECT),
                         code_pins=CODE_PINS if a.code_sha256 is None else a.code_sha256,
                         worker_pins=a.worker_sha256, cases=a.case, linker=a.linker)
    except (Refusal, OSError) as exc:
        p.exit(2, f'refused: {exc}\n')
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
