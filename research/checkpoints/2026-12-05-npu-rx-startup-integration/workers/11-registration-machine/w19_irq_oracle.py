"""Bounded RV32 disassembly oracle (s2-s4) and strict-C11 hosted s5 adapter.

This is not a byte decoder, boot runner, PLIC, or interrupt emulator.
"""
import ctypes as C
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
from types import MappingProxyType

BASE = 0x84000000
WRAP, REGISTER, ROUTE = 0x84003254, 0x84003106, 0x84003200
DEFAULT, LOGGER = 0x8400309C, 0x840048F4
RANGE_FMT, SLOT_NAME, ROUTE_NAME, OCCUPIED_FMT = (
    0x8401AB08, 0x8401AA30, 0x8401AA78, 0x8401AB30)
CORE0, OTHER = 0x0C002000, 0x0C003000
# Synthetic addresses; no firmware SRAM/stack placement assertion.
GP0, GP1, SP, STOP = 0x42001000, 0x42009004, 0x47101000, 0x47300000
MASK32 = 0xFFFFFFFF
CALLEE_SAVED = (2, 3, 4, 8, 9, *range(18, 28))
CALLER_POISON = (5, 6, 7, *range(11, 18), *range(28, 32))
ARITIES = MappingProxyType({RANGE_FMT: 4, OCCUPIED_FMT: 2})
REGS = {r: i for i, r in enumerate(
    ('zero ra sp gp tp t0 t1 t2 s0 s1 a0 a1 a2 a3 a4 a5 a6 a7 '
     's2 s3 s4 s5 s6 s7 s8 s9 s10 s11 t3 t4 t5 t6').split())}

# Transcriptions, retaining every PC and compressed spelling. PC columns are
# relative to BASE; operands denoting branch/jump targets remain absolute.
BLOCKS = (
    (WRAP, 0x8400326A, '''
3254 c.addi sp,-0x10
3256 c.swsp s0,0x8(sp)
3258 c.swsp ra,0xc(sp)
325a c.mv s0,a0
325c c.jal 0x84003106
325e c.mv a0,s0
3260 c.lwsp s0,0x8(sp)
3262 c.lwsp ra,0xc(sp)
3264 c.li a1,0x0
3266 c.addi sp,0x10
3268 c.j 0x84003200
'''),  # s2:14-24
    (REGISTER, 0x8400315E, '''
3106 li a5,0xbf
310a blt a5,a0,0x84003136
310e auipc a4,0x0
3112 addi a4,a4,-0x72
3116 addi a5,gp,0x4a8
311a slli a3,a0,0x2
311e beq a1,a4,0x84003130
3122 c.beqz a1,0x84003130
3124 add a2,a5,a3
3128 c.lw a2,0x0(a2)
312a beq a2,a4,0x84003130
312e c.bnez a2,0x84003150
3130 c.add a5,a3
3132 c.sw a1,0x0(a5)
3134 ret
3136 c.mv a2,a0
3138 li a3,0xbf
313c auipc a1,0x18
3140 addi a1,a1,-0x70c
3144 auipc a0,0x18
3148 addi a0,a0,-0x63c
314c j 0x840048f4
3150 c.mv a1,a0
3152 auipc a0,0x18
3156 addi a0,a0,-0x622
315a j 0x840048f4
'''),  # s3:26-51
    (ROUTE, 0x84003250, '''
3200 li a5,0xbf
3204 blt a5,a0,0x84003236
3208 addi a2,a0,0x1
320c srai a5,a2,0x5
3210 c.slli a5,0x2
3212 lui a4,0xc003
3216 c.add a4,a5
3218 c.lw a1,0x0(a4)
321a c.li a0,0x1
321c sll a0,a0,a2
3220 not a3,a0
3224 c.and a3,a1
3226 c.sw a3,0x0(a4)
3228 lui a4,0xc002
322c c.add a5,a4
322e c.lw a4,0x0(a5)
3230 c.or a0,a4
3232 c.sw a0,0x0(a5)
3234 ret
3236 c.mv a2,a0
3238 li a3,0xbf
323c auipc a1,0x18
3240 addi a1,a1,-0x7c4
3244 auipc a0,0x18
3248 addi a0,a0,-0x73c
324c j 0x840048f4
'''),  # s4:27-52
)
LISTING_SHA256 = sha256(''.join(b[2] for b in BLOCKS).encode('ascii')).hexdigest()
ENTRIES = (WRAP, REGISTER, ROUTE)


class Fault(RuntimeError):
    """Outside the bounded execution model; never a successful comparison."""


def need(condition, message):
    if not condition:
        raise Fault(message)


def u32(x):
    return x & MASK32


def s32(x):
    return (x ^ 0x80000000) - 0x80000000  # x is a register word


def decode(pc, mnemonic, operands):
    """Normalize only this listing's RV32/RVC forms to typed operations."""
    a = operands.split(',') if operands else []
    op = mnemonic
    # Both RET sites are followed by a PC exactly 2 bytes later (C.JR ra).
    size = 2 if op.startswith('c.') or op == 'ret' else 4
    if op in ('c.addi', 'c.slli', 'c.add', 'c.and', 'c.or'):
        op, a = op[2:], [a[0], a[0], a[1]]
    elif op in ('c.swsp', 'c.lwsp', 'c.sw', 'c.lw'):
        op = op[2:4]
    elif op in ('c.beqz', 'c.bnez'):
        op, a = op[2:-1], [a[0], 'zero', a[1]]
    elif op in ('j', 'c.j', 'c.jal'):
        op, a = 'jal', ['ra' if op == 'c.jal' else 'zero', a[0]]
    elif op in ('li', 'c.li'):
        op, a = 'addi', [a[0], 'zero', a[1]]
    elif op == 'c.mv':
        op, a = 'add', [a[0], 'zero', a[1]]
    elif op == 'not':
        op, a = 'xori', [a[0], a[1], '-1']
    elif op == 'ret':
        op, a = 'jalr', ['zero', 'ra', '0']
    if op in ('lw', 'sw'):
        match = re.fullmatch(r'(-?0x[0-9a-f]+)\(([a-z0-9]+)\)', a[1])
        need(match is not None, f'unexpected memory operand at {pc:#x}')
        a = [a[0], match[2], match[1]]
    formats = {
        'addi': 'rri', 'srai': 'rri', 'slli': 'rri', 'xori': 'rri',
        'add': 'rrr', 'and': 'rrr', 'or': 'rrr', 'sll': 'rrr',
        'auipc': 'ri', 'lui': 'ri', 'lw': 'rri', 'sw': 'rri',
        'blt': 'rrt', 'beq': 'rrt', 'bne': 'rrt', 'jal': 'rt', 'jalr': 'rri',
    }
    fmt = formats.get(op)
    need(fmt is not None and len(fmt) == len(a), f'unsupported instruction at {pc:#x}: {mnemonic}')
    args = tuple(REGS[v] if t == 'r' else int(v, 0) for t, v in zip(fmt, a))
    imm = args[-1]
    if fmt.endswith('t'):
        bits = (12 if size == 2 else 21) if op == 'jal' else (9 if size == 2 else 13)
        displacement = imm - pc
        need(displacement % 2 == 0 and -(1 << (bits-1)) <= displacement < (1 << (bits-1)),
             f'invalid control displacement at {pc:#x}')
    elif op in ('srai', 'slli'):
        need(0 <= imm < 32, f'invalid RV32 shift at {pc:#x}')
    elif op in ('auipc', 'lui'):
        need(0 <= imm < 1 << 20, f'invalid U immediate at {pc:#x}')
    elif fmt.endswith('i'):
        need(-2048 <= imm < 2048, f'invalid I/S immediate at {pc:#x}')
    return size, op, args


def program():
    code = {}
    for start, end, text in BLOCKS:
        next_pc = start
        for line in text.strip().splitlines():
            offset, mnemonic, *operands = line.split()
            pc = BASE + int(offset, 16)
            need(pc == next_pc and pc % 2 == 0 and pc not in code, f'bad listing PC {pc:#x}')
            code[pc] = decode(pc, mnemonic, ' '.join(operands))
            next_pc += code[pc][0]
        need(next_pc == end, f'bad listing span at {start:#x}')
    for pc, (_, op, args) in code.items():
        if op in ('blt', 'beq', 'bne', 'jal'):
            need(args[-1] in code or (op == 'jal' and args == (0, LOGGER)),
                 f'control target outside spans at {pc:#x}')
    return MappingProxyType(code)


CODE = program()


class CSRStorage:
    """Only s7's three observed machine CSR words, as passive 32-bit state.

    No WARL, pending/privilege transitions, trap vectors, or delivery. The
    selected instruction decoder admits no CSR/SYSTEM instructions because
    none are in s2-s4. Accessors expose an audited storage model, not opcodes.
    """
    NUMBERS = (0x300, 0x304, 0x305)  # mstatus, mie, mtvec

    def __init__(self, seed, events):
        need(len(seed) == len(self.NUMBERS), 'bad CSR seed')
        self._words = dict(zip(self.NUMBERS, map(u32, seed)))
        self._events = events

    def snapshot(self):
        return tuple((csr, self._words[csr]) for csr in self.NUMBERS)

    def read(self, csr):
        need(csr in self._words, f'unmodeled CSR {csr:#x}')
        value = self._words[csr]
        self._events.append(('csr-r', csr, 4, value))
        return value

    def write(self, csr, value):
        need(csr in self._words, f'unmodeled CSR {csr:#x}')
        self._words[csr] = u32(value)
        self._events.append(('csr-w', csr, 4, self._words[csr]))


def slot(gp, source):
    return gp + 0x4A8 + 4 * source


def logger_result(index):
    return u32(0xD1A60031 + index * 0x101)


class Bus:
    """Exactly 192 slot words and 2 x 7 MMIO storage words, nothing else."""
    def __init__(self, gp=GP0, palette=0, previous=None, slot_fill=None):
        need(gp in (GP0, GP1) and palette in (0, 1, 2), 'unsupported fixture')
        self.gp = gp
        self.events = []
        self.calls = 0
        self.csrs = CSRStorage(((0, 0, 0x84000300), (8, 0x800, 0x84000300),
                                (0, 0x800, 0x84000500))[palette], self.events)
        self.words = {slot(gp, i): 0x60CA0000 + 4*i if slot_fill is None else u32(slot_fill)
                      for i in range(192)}
        for i, old in (previous or {}).items():
            need(0 <= i < 192, 'slot seed outside table')
            self.words[slot(gp, i)] = u32(old)
        for i in range(7):
            other, core = ((0, 0), (MASK32, MASK32),
                           (0xA5BDD31F ^ (0x01010101 * i),
                            0x5A428CE0 ^ (0x01020408 * i)))[palette]
            self.words[OTHER + 4*i], self.words[CORE0 + 4*i] = other, core
        self._addresses = frozenset(self.words)

    def _access(self, kind, addr, width):
        need(width == 4 and addr % 4 == 0 and addr in self._addresses,
             f'unmodeled {kind} {addr:#010x}/{width}')
        need(addr in self.words, f'missing modeled word {addr:#010x}')

    def read(self, addr, width):
        self._access('read', addr, width)
        value = self.words[addr]
        self.events.append(('r', addr, width, value))
        return value

    def write(self, addr, width, value):
        self._access('write', addr, width)
        self.words[addr] = u32(value)
        self.events.append(('w', addr, width, self.words[addr]))

    def call(self, addr, argc, a0, a1, a2, a3):
        need(addr == LOGGER and ARITIES.get(a0) == argc,
             f'unmodeled helper {addr:#x}/{argc}, a0={a0:#x}')
        ret = logger_result(self.calls)
        self.calls += 1
        # Native has no argc register: use evidenced format arity. a2/a3
        # are not part of the occupied diagnostic, even if they differ.
        self.events.append(('call', addr, argc, (a0, a1, a2, a3)[:argc], ret))
        return ret


def initial_reg(i):
    return u32(0x597C0300 + i * 0x10D)


def check_args(entry, source, callback):
    need(entry in ENTRIES, f'unmodeled routine {entry:#x}')
    need(-(1 << 31) <= source < (1 << 31) and 0 <= callback <= MASK32,
         'inputs must be an int32 source and uint32 callback word')


@dataclass(frozen=True)
class Entry:
    pc: int
    a0: int
    a1: int
    sp: int
    ra: int
    s0: int


@dataclass(frozen=True)
class NativeResult:
    a0: int
    entries: tuple
    stack: tuple
    steps: int


def native(bus, entry, source, callback, budget=128):
    check_args(entry, source, callback)
    need(0 < budget <= 128, 'instruction budget must be 1..128')
    regs = [0] + [initial_reg(i) for i in range(1, 32)]
    regs[1], regs[2], regs[3], regs[10], regs[11] = STOP, SP, bus.gp, u32(source), callback
    saved = tuple(regs[i] for i in CALLEE_SAVED)
    entries, private_trace = [], []
    frame = {SP - 4*i: 0xBAAC0000 + i for i in range(1, 5)}
    pc, steps = entry, 0

    def set_reg(d, value):
        if d:
            regs[d] = u32(value)

    while pc != STOP and steps < budget:
        steps += 1
        if pc in ENTRIES:
            entries.append(Entry(pc, regs[10], regs[11], regs[2], regs[1], regs[8]))
        if pc == LOGGER:
            # Tail call: return to the live ra, not to the branch after it.
            ret_pc = regs[1]
            regs[10] = bus.call(LOGGER, ARITIES.get(regs[10], 0), *regs[10:14])
            for j in CALLER_POISON:
                regs[j] = 0xBADC0000 + j
            pc = ret_pc
            continue
        need(pc in CODE, f'fetch outside the listing at {pc:#010x}')
        size, op, args = CODE[pc]
        nxt = u32(pc + size)
        d, r = args[:2]
        if op in ('lui', 'auipc'):
            set_reg(d, (r << 12) + (pc if op == 'auipc' else 0))
        else:
            x = args[2] if len(args) == 3 else None
            if op == 'addi':
                set_reg(d, regs[r] + x)
            elif op == 'xori':
                set_reg(d, regs[r] ^ x)
            elif op == 'srai':
                set_reg(d, s32(regs[r]) >> x)
            elif op == 'slli':
                set_reg(d, regs[r] << x)
            elif op == 'sll':
                set_reg(d, regs[r] << (regs[x] & 31))
            elif op == 'add':
                set_reg(d, regs[r] + regs[x])
            elif op == 'or':
                set_reg(d, regs[r] | regs[x])
            elif op == 'and':
                set_reg(d, regs[r] & regs[x])
            elif op in ('lw', 'sw'):
                addr = u32(regs[r] + x)
                try:
                    if addr in frame:
                        if op == 'sw':
                            frame[addr] = regs[d]
                        else:
                            set_reg(d, frame[addr])
                        private_trace.append(('r' if op == 'lw' else 'w', pc, addr, 4, frame[addr]))
                    elif op == 'lw':
                        set_reg(d, bus.read(addr, 4))
                    else:
                        bus.write(addr, 4, regs[d])
                except Fault as exc:
                    raise Fault(f'{pc:#010x}: {exc}') from exc
            elif op == 'jal':
                set_reg(d, nxt)
                nxt = r
            elif op == 'jalr':
                target = u32(regs[r] + x) & ~1
                set_reg(d, nxt)
                nxt = target
            elif op in ('blt', 'beq', 'bne'):
                a, b = regs[d], regs[r]
                taken = s32(a) < s32(b) if op == 'blt' else ((a == b) if op == 'beq' else (a != b))
                if taken:
                    nxt = x
            else:
                raise Fault(f'unhandled {op} at {pc:#010x}')
        pc = nxt
    need(pc == STOP, f'instruction budget exhausted at {pc:#010x}')
    need(regs[0] == 0 and tuple(regs[i] for i in CALLEE_SAVED) == saved, 'native caller state corrupted')
    return NativeResult(regs[10], tuple(entries), tuple(private_trace), steps)


HERE = Path(__file__).resolve().parent
PROJECT_INPUTS = {
    'routine.c': 'research/checkpoints/2026-12-05-npu-startup-workers/workers/07-irq-registration/routine.c',
    'w19.h': 'research/checkpoints/2026-12-05-npu-startup-workers/w19.h',
}


def text_key(blob):
    return blob.replace(b'\r\n', b'\n').rstrip(b'\n')


class Hosted:
    """Compile the s5/s6 snapshots in a caller-owned temporary directory."""
    READ = C.CFUNCTYPE(C.c_uint32, C.c_uint32, C.c_uint)
    WRITE = C.CFUNCTYPE(None, C.c_uint32, C.c_uint, C.c_uint32)
    CALL = C.CFUNCTYPE(C.c_uint32, C.c_uint32, C.c_uint, *([C.c_uint32] * 4))
    FENCE = C.CFUNCTYPE(None)

    def __init__(self, scratch, repo=None):
        self.bus, self.error = None, None
        self.inputs = {}
        for name in (*PROJECT_INPUTS, 'irq_registration.h', 'host_bridge.c'):
            blob = (HERE / name).read_bytes()
            self.inputs[name] = sha256(blob).hexdigest()
            if repo is not None and name in PROJECT_INPUTS:
                observed = (Path(repo) / PROJECT_INPUTS[name]).read_bytes()
                need(text_key(observed) == text_key(blob), f'{name} does not match the evidence snapshot')
            (scratch / name).write_bytes(blob)
        cmd = [os.environ.get('CC', 'cc'), '-std=c11', '-DW19_HOSTED', '-Wall', '-Wextra', '-Werror',
               '-O2', '-fPIC', '-shared', 'routine.c', 'host_bridge.c', '-o', 'irq_host.so']
        p = subprocess.run(cmd, cwd=scratch, check=False, capture_output=True, text=True, timeout=60)
        need(p.returncode == 0, 'host C compilation failed:\n' + p.stderr)
        self.library = C.CDLL(str((scratch / 'irq_host.so').resolve()))
        bind = self.library.w19_bind
        bind.argtypes = [self.READ, self.WRITE, self.CALL, self.FENCE]
        bind.restype = None
        self.callbacks = tuple(factory(self._hook(kind)) for factory, kind in (
            (self.READ, 'read'), (self.WRITE, 'write'), (self.CALL, 'call'), (self.FENCE, 'fence')))
        bind(*self.callbacks)
        self.functions = {}
        for ep, name in ((WRAP, '3254_at_gp'), (REGISTER, '3106_at_gp'), (ROUTE, '3200')):
            fn = getattr(self.library, 'w19_irq_' + name)
            fn.restype = C.c_uint32
            fn.argtypes = [C.c_int32] if ep == ROUTE else [C.c_uint32, C.c_int32, C.c_uint32]
            self.functions[ep] = fn

    def _hook(self, kind):
        def hook(*args):
            if self.error is None:
                try:
                    need(self.bus is not None and kind != 'fence', f'unmodeled hosted {kind}')
                    return getattr(self.bus, kind)(*args)
                except Exception as exc:
                    # ctypes otherwise prints and discards exceptions in callbacks.
                    self.error = exc
            return None if kind in ('write', 'fence') else 0
        return hook

    def run(self, bus, entry, source, callback):
        check_args(entry, source, callback)
        need(self.bus is None, 'host bridge is non-reentrant')
        self.bus, self.error = bus, None
        fn = self.functions[entry]
        try:
            a0 = fn(source) if entry == ROUTE else fn(bus.gp, source, callback)
        finally:
            self.bus = None
        if self.error is not None:
            exc, self.error = self.error, None
            raise exc
        return a0
