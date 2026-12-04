"""Offline differential probes of the selected RV32 CODE at 990e and 9960."""
from dataclasses import asdict, dataclass
from hashlib import sha256
from struct import pack

CODE_BASE = 0x84000000
# s8 build.parent_code / primary_cross.primary-code-cold-data.code (primary pair).
CODE_SHA256 = "9abef96dc13eb115d31989f3c363b54bae2d818941f16eb4724f204c7338e47b"
COHORTS = {CODE_SHA256: 'experimental-primary',
           '3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b': 'production-tx7',
           '9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e': 'experimental-rx-startup'}
CODE_CEILING = 0x84009FC8
WINDOWS = {"990e": (0x8400990E, 0x8400994A), "9960": (0x84009960, 0x840099B4)}
STATUS_990E, PEER_990E, STATUS_9960 = 0x1FB5080C, 0x3E9046C0, 0x1FB50FE4
DELAY, TAIL, CALLER = 0x84003712, 0x84004E1C, 0x47300000
PAGE, STACK, SP = 0x1000, 0x47100000, 0x47100FB0
MAX_WORDS, MAX_STEPS = 64, 4096

# Instruction starts, from s2/s3. No instructions from between or beyond the windows.
_STARTS = {k: tuple(CODE_BASE + a for a in offsets) for k, offsets in {
    "990e": (0x990e, 0x9910, 0x9914, 0x9916, 0x991a, 0x991e, 0x9922, 0x9924,
             0x9926, 0x9928, 0x992c, 0x9930, 0x9932, 0x9936, 0x993a, 0x993c,
             0x9940, 0x9942, 0x9944, 0x9946, 0x9948),
    "9960": (0x9960, 0x9962, 0x9966, 0x9968, 0x996a, 0x996c, 0x996e, 0x9972,
             0x9976, 0x997a, 0x997c, 0x997e, 0x9980, 0x9984, 0x9988, 0x998a,
             0x998c, 0x998e, 0x9990, 0x9992, 0x9996, 0x999a, 0x999e, 0x99a2,
             0x99a4, 0x99a6, 0x99a8, 0x99ac, 0x99b0, 0x99b2),
}.items()}
_LOADS = {  # pc -> (address, destination x-register number)
    "990e": {0x8400991E: (STATUS_990E, 14), 0x84009922: (PEER_990E, 15),
             0x84009936: (STATUS_990E, 15), 0x8400993A: (PEER_990E, 14)},
    "9960": {0x84009976: (STATUS_9960, 15), 0x8400999E: (STATUS_9960, 15)},
}
_EXITS = {  # Permitted next PC for the actual native transfer instruction.
    "990e": {0x84009932: DELAY, 0x84009948: CALLER},
    "9960": {0x8400996E: DELAY, 0x84009984: DELAY, 0x84009992: TAIL,
             0x8400999A: DELAY, 0x840099AC: DELAY},
}
_FRAME_WORDS = (SP - 12, SP - 8, SP - 4)
_SAVED = (2, 3, 4, 8, 9, *range(18, 28))  # sp, gp, tp, s0..s11
_VOLATILE = (5, 6, 7, *range(10, 18), *range(28, 32))


class InputError(ValueError):
    """Not the pinned raw CODE payload or not a bounded u32 read schedule."""


class ProbeError(RuntimeError):
    """Unexpected engine behavior, scope violation or differential mismatch."""


def _selected(raw):
    if type(raw) not in (bytes, bytearray, memoryview):
        raise InputError("supply raw CODE bytes, not a path, container or digest")
    try:
        view = memoryview(raw)
    except ValueError as exc:
        raise InputError("released CODE buffer") from exc
    if view.ndim != 1 or view.itemsize != 1 or not view.c_contiguous:
        raise InputError("CODE must be a contiguous one-dimensional byte buffer")
    if view.nbytes < max(end for _, end in WINDOWS.values()) - CODE_BASE:
        raise InputError("CODE is shorter than the reviewed windows")
    # Use the same immutable snapshot for hashing and for all guest copies.
    code = raw if type(raw) is bytes else view.tobytes()
    if sha256(code).hexdigest() not in COHORTS:
        raise InputError("raw CODE SHA-256 not on the fixed cohort allowlist")
    return code


def _words(values):
    if type(values) not in (list, tuple) or len(values) > MAX_WORDS:
        raise InputError(f"use a tuple/list of at most {MAX_WORDS} u32 samples per address")
    values = tuple(values)
    if any(type(v) is not int or not 0 <= v <= 0xffffffff for v in values):
        raise InputError("each sample must be an unsigned 32-bit integer")
    return values


@dataclass(frozen=True)
class _Case:
    loop: str
    status_words: tuple
    peer_words: tuple
    wait_returns: int | None


def _case(loop, status_words, peer_words=(), *, wait_returns=None):
    if wait_returns is not None and (type(wait_returns) is not int or
                                     not 0 <= wait_returns <= MAX_STEPS):
        raise InputError(f"wait_returns must be None or an integer in [0, {MAX_STEPS}]")
    return _Case(loop, _words(status_words), _words(peer_words), wait_returns)


@dataclass(frozen=True)
class _Result:
    outcome: str
    stop_pc: int
    trace: tuple
    pending: tuple | None = None


class _Pending(Exception):
    pass


def _oracle(c):
    """Behavioral reference, with no VM, instruction stepping, or guest hooks."""
    status, peer = iter(c.status_words), iter(c.peer_words)
    events = []
    completed = 0

    def read(script, pc, address):
        try:
            word = next(script)
        except StopIteration:
            raise _Pending(pc, ("read", address, 4)) from None
        events.append(("read", pc, address, 4, word))
        return word

    def wait(pc, delay_arg):
        nonlocal completed
        returns = c.wait_returns is None or completed < c.wait_returns
        events.append(("wait", pc, DELAY, delay_arg, pc + 4, returns))
        if not returns:
            raise _Pending(DELAY, ("wait_return", DELAY, pc + 4))
        completed += 1

    try:
        if c.loop == "990e":
            hw = read(status, 0x8400991E, STATUS_990E)
            ref = read(peer, 0x84009922, PEER_990E)
            while hw != ref:
                wait(0x84009932, 10)
                hw = read(status, 0x84009936, STATUS_990E)
                ref = read(peer, 0x8400993A, PEER_990E)
            events.append(("return", 0x84009948, CALLER))
            return _Result("returned", CALLER, tuple(events))

        seen_quiet = False
        wait(0x8400996E, 100)
        while True:
            if read(status, 0x84009976, STATUS_9960) & 0xffff:
                while True:
                    wait(0x8400999A, 100)
                    if not (read(status, 0x8400999E, STATUS_9960) & 0xffff):
                        break
                wait(0x840099AC, 100)
            else:
                wait(0x84009984, 100)
                if seen_quiet:
                    events.append(("tail", 0x84009992, TAIL, CALLER))
                    return _Result("tail_boundary", TAIL, tuple(events))
            seen_quiet = True
    except _Pending as exc:
        pc, request = exc.args
        return _Result("incomplete", pc, tuple(events), request)


def _page(address):
    return address & -PAGE


def _need(condition, message):
    if not condition:
        raise ProbeError(message)


class _Guest:
    def __init__(self, code, loop):
        # Verification of the supplied buffer precedes importing/making a guest.
        try:
            import unicorn as uc
            from unicorn import riscv_const as rv
        except ImportError as exc:
            raise ProbeError("host needs Unicorn with RV32/RVC support") from exc
        self.uc = uc
        self.u = u = uc.Uc(uc.UC_ARCH_RISCV, uc.UC_MODE_RISCV32)
        self.x = tuple(getattr(rv, f"UC_RISCV_REG_X{i}") for i in range(32))
        self.pc_reg = rv.UC_RISCV_REG_PC
        self.loads, self.exits = _LOADS[loop], _EXITS[loop]
        begin, end = WINDOWS[loop]
        pcs = _STARTS[loop]
        _need(begin == pcs[0] < end <= CODE_CEILING and _page(begin) == _page(end - 1),
              "invalid original window")
        self.starts = frozenset(pcs)
        for pc, following in zip(pcs, (*pcs[1:], end)):
            b = code[pc - CODE_BASE]
            size = 2 if b & 3 != 3 else 4
            _need(b & 0x1f != 0x1f and pc + size == following,
                  f"selected bytes disagree with reviewed RV32 instruction boundary {pc:#x}")
        rx = uc.UC_PROT_READ | uc.UC_PROT_EXEC
        # Empty landing pages only: no helper bodies, caller, or trampoline bytes.
        for page in {_page(begin), _page(CALLER), *(_page(a) for a in self.exits.values())}:
            u.mem_map(page, PAGE, rx)
        u.mem_write(begin, code[begin - CODE_BASE:end - CODE_BASE])
        for page in {_page(address) for address, _ in self.loads.values()}:
            u.mem_map(page, PAGE, uc.UC_PROT_READ)  # guest loads only
        u.mem_map(STACK, PAGE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        for i in range(1, 32):
            u.reg_write(self.x[i], 0x53102200 + 13 * i)
        # Synthetic entry into an isolated, ordinary function. No dispatcher.
        u.reg_write(self.x[2], SP)
        u.reg_write(self.x[1], CALLER)
        u.reg_write(self.pc_reg, begin)
        self.saved = self._saved()
        u.hook_add(uc.UC_HOOK_CODE, self._on_code)
        u.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self._on_mem)

    def _saved(self):
        return tuple(self.u.reg_read(self.x[i]) for i in _SAVED)

    def _reject(self, why):
        self.bad = why
        self.u.emu_stop()

    def _on_code(self, vm, address, _size, _):
        if self.started or address != self.current:
            self._reject(f"unexpected instruction entry {address:#x}")
        self.started = True

    def _on_mem(self, vm, access, address, size, _value, _):
        if (self.started and self.load is not None and self.mem is None and
                access == self.uc.UC_MEM_READ and (address, size) == (self.load[0], 4)):
            self.mem = (address, size)  # observed guest bus request, not a scripted event
        elif not (self.started and self.load is None and size == 4 and
                  address in _FRAME_WORDS and access in (self.uc.UC_MEM_READ, self.uc.UC_MEM_WRITE)):
            self._reject(f"unexpected memory access {access} at {address:#x}/{size}")

    def pc(self):
        return self.u.reg_read(self.pc_reg)

    def step(self, pc, sample):
        _need(pc == self.pc() and pc in self.starts, f"out-of-window step {pc:#x}")
        self.current, self.load = pc, self.loads.get(pc)
        self.started, self.bad, self.mem = False, None, None
        expected_exit = self.exits.get(pc)
        try:
            if self.load is not None:
                # Host seeds only emulated memory before the permitted 32-bit load.
                self.u.mem_write(self.load[0], pack("<I", sample))
            self.u.emu_start(pc, expected_exit or CALLER, count=1)
        except self.uc.UcError as exc:
            raise ProbeError(f"Unicorn fault at {pc:#x}: {self.bad or exc}") from exc
        _need(self.started and self.bad is None, self.bad or f"no native step at {pc:#x}")
        next_pc = self.pc()
        _need(next_pc == expected_exit if expected_exit is not None else
              next_pc in self.starts and next_pc != pc, f"unexpected next PC {pc:#x} -> {next_pc:#x}")
        event = None
        if self.load is not None:
            word = self.u.reg_read(self.x[self.load[1]])
            _need(self.mem is not None and word == sample, f"load did not deliver word at {pc:#x}")
            event = ("read", pc, *self.mem, word)
        return next_pc, event

    def finish_wait(self, link):
        # ABI-local model of an ordinary delay return. Do not rewrite x1.
        for i in _VOLATILE:
            self.u.reg_write(self.x[i], 0x6BC00000 + i)
        self.u.reg_write(self.pc_reg, link)

    def caller_link(self):
        link = self.u.reg_read(self.x[1])
        _need(link == CALLER and self._saved() == self.saved, "caller frame/link not restored")
        return link


def _native(code, c):
    guest = _Guest(code, c.loop)
    if c.loop == "990e":
        scripts = {STATUS_990E: iter(c.status_words), PEER_990E: iter(c.peer_words)}
    else:
        scripts = {STATUS_9960: iter(c.status_words)}
    events, completed = [], 0
    for _ in range(MAX_STEPS):
        pc = guest.pc()
        sample = None
        if pc in guest.loads:
            address, _rd = guest.loads[pc]
            sample = next(scripts[address], None)
            if sample is None:
                # Stop BEFORE the load. No zero, hold-last, or fabricated read.
                return _Result("incomplete", pc, tuple(events), ("read", address, 4))
        dest, event = guest.step(pc, sample)
        if event is not None:
            events.append(event)
        if dest == DELAY:
            link = guest.u.reg_read(guest.x[1])
            _need(link == pc + 4 and link in guest.starts, f"wrong native delay link {link:#x}")
            returns = c.wait_returns is None or completed < c.wait_returns
            events.append(("wait", pc, dest, guest.u.reg_read(guest.x[10]), link, returns))
            if not returns:
                return _Result("incomplete", dest, tuple(events), ("wait_return", dest, link))
            completed += 1
            guest.finish_wait(link)
        elif dest == CALLER:
            guest.caller_link()
            events.append(("return", pc, dest))
            return _Result("returned", dest, tuple(events))
        elif dest == TAIL:
            events.append(("tail", pc, dest, guest.caller_link()))
            return _Result("tail_boundary", dest, tuple(events))
    raise ProbeError("instruction safety limit reached (not a matched pending case)")


def _compare(code, c):
    expected, observed = _oracle(c), _native(code, c)
    if expected != observed:
        for i, (e, a) in enumerate(zip(expected.trace, observed.trace)):
            if e != a:
                raise ProbeError(f"{c.loop}: event {i}: expected {e!r}, observed {a!r}")
        raise ProbeError(f"{c.loop}: trace length, exit or pending mismatch: "
                         f"expected {expected!r}, observed {observed!r}")
    return {**asdict(c), **asdict(observed)}


def probe_990e(raw, status_words, peer_words, *, wait_returns=None):
    """Check one fresh 990e guest. Inputs are per-address finite u32 samples."""
    return _compare(_selected(raw), _case("990e", status_words, peer_words,
                                          wait_returns=wait_returns))


def probe_9960(raw, status_words, *, wait_returns=None):
    """Check one fresh 9960 guest. Stop at the actual tail target, if reached."""
    return _compare(_selected(raw), _case("9960", status_words, wait_returns=wait_returns))


def _cases():
    return {
        "990e_equal_nonzero": _case("990e", (0x89abcdef,), (0x89abcdef,)),
        "990e_upper_difference": _case("990e", (0x00000055, 0x80000055), (0x80000055,) * 2),
        "990e_moving_peer": _case("990e", (7, 8, 8), (1, 7, 8)),
        "990e_still_unequal": _case("990e", (0x80000055,) * 6, (0x55,) * 6),
        "990e_pending_peer": _case("990e", (3, 4), (2,)),
        "990e_pending_wait": _case("990e", (3, 4), (2, 4), wait_returns=0),
        "9960_zero": _case("9960", (0, 0)),
        "9960_upper_only": _case("9960", (0xffff0000, 0x80000000, 1)),
        "9960_busy_then_quiet": _case("9960", (0x8000, 0x12000002, 0x56780000, 0)),
        "9960_reasserted": _case("9960", (0, 2, 0, 0x10000, 1)),
        "9960_still_busy": _case("9960", (0x8000, 2, 1, 0xffffffff, 0x12000080, 0x8000)),
        "9960_pending_after_quiet": _case("9960", (0x11110000,)),
        "9960_pending_after_inner_clear": _case("9960", (1, 0)),
        "9960_pending_final_wait": _case("9960", (0, 0), wait_returns=2),
    }


def check(raw):
    """Run the built-in comparisons on an explicitly supplied pinned raw byte buffer."""
    code = _selected(raw)
    results = {name: _compare(code, case) for name, case in _cases().items()}
    pin = sha256(code).hexdigest()
    return {"matched": True, "code_sha256": pin, "cohort": COHORTS[pin], "windows": dict(WINDOWS),
            "physical": False, "cases": results}
