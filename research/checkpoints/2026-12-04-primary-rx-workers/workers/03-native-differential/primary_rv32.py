#!/usr/bin/env python3
"""Offline RV32 leaf differential: selected primary RX and the receipt-bound detour."""
import argparse
from dataclasses import asdict
import json
import sys

from primary_rv32_cases import (
    ABI, Edge, HarnessError, PAGE, REOFFER, REOFFER_FOLLOWUPS, Region, Tape, Trace, U32,
    after_return, assert_same, expected, make_fixture, need, normal_cases, reoffer_case,
    return_event, sram_sha256,
)
from primary_rv32_images import (
    BODY_ENTRY, DEFER_SITE, DEFER_TAIL, FREE, NATIVE_DROP1, NATIVE_EPILOGUE,
    NATIVE_JALS, NATIVE_REFUSE, NATIVE_RET, PUBLISH, TAIL_BYTES, TAIL_JUMP, jal_at,
    load_native, load_primary,
)

STACK = 0x22000000
TOP = STACK + 2 * PAGE
STOP = 0x84102000                       # private caller landing pad, not firmware
RET = bytes.fromhex('67800000')          # jalr x0, 0(ra), used only at controlled leaves
CRET = bytes.fromhex('8280')
EBREAK = bytes.fromhex('73001000')
SERVICES = {PUBLISH: 'publish', FREE: 'free'}
S_REGS = (8, 9, *range(18, 28))
SAVED = (3, 4, *S_REGS)
VOLATILE = (5, 6, 7, *range(10, 18), 28, 29, 30, 31)
FRAME = 0x50
FRAME_SLOTS = ((1, 0x4C), *zip(S_REGS, range(0x48, 0x18, -4)))
DEFER_PATH = (DEFER_SITE, DEFER_TAIL, TAIL_JUMP, *range(NATIVE_EPILOGUE, NATIVE_RET + 2, 2))
DEFAULT_LIMIT = 100_000


def links_ra(insn):
    w = int.from_bytes(insn, 'little')
    if len(insn) == 4:
        return (w >> 7) & 31 == 1 and (w & 0x7F == 0x6F or w & 0x707F == 0x67)
    return len(insn) == 2 and (w & 0xE003 == 0x2001 or
                              (w & 0xF07F == 0x9002 and (w >> 7) & 31 != 0))


def assert_abi(want, got, boundary):
    need(want.sp == got.sp, f'{boundary} did not restore sp')
    need(want.ra == got.ra, f'{boundary} did not preserve ra')
    for (i, value), (_, actual) in zip(want.saved, got.saved, strict=True):
        need(value == actual, f'{boundary} did not preserve x{i}')


def run_guest(fixture, image, instruction_limit=DEFAULT_LIMIT):
    """Invoke an admitted image on a fresh guest; observe machine edges and SRAM."""
    try:
        from unicorn import (
            Uc, UcError, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE,
            UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ,
            UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC,
        )
        from unicorn import riscv_const as rv
    except ImportError as exc:
        raise HarnessError('guest execution requires Unicorn 2 with RV32 support') from exc
    need(instruction_limit > 0, 'instruction limit must be positive')
    native, candidate = image.kind == 'native', image.kind == 'candidate'
    lane = fixture.case.lane
    context = f'{fixture.case.name}/{image.kind}'
    vm = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    regs = tuple(getattr(rv, f'UC_RISCV_REG_X{i}') for i in range(32))
    ram_perms = UC_PROT_READ | UC_PROT_WRITE
    code_perms = UC_PROT_READ | UC_PROT_EXEC
    mapped = []

    def install(base, data, perms):
        size = (len(data) + PAGE - 1) & -PAGE
        need(base % PAGE == 0 and size > 0 and 0 <= base < base + size <= 1 << 32,
             f'{context}: bad mapping at {base:#x}')
        need(not any(base < end and low < base + size for low, end in mapped),
             f'{context}: colliding mapping at {base:#x}')
        mapped.append((base, base + size))
        vm.mem_map(base, size, ram_perms)
        vm.mem_write(base, data)
        if perms != ram_perms:
            vm.mem_protect(base, size, perms)

    pages = {}

    def code_at(pc, data):
        base, off = pc & -PAGE, pc % PAGE
        need(off + len(data) <= PAGE, f'{context}: text slice crosses page at {pc:#x}')
        page = pages.setdefault(base, bytearray(PAGE))
        page[off:off + len(data)] = data

    def word(address, width):
        return int.from_bytes(vm.mem_read(address, width), 'little')

    def reg(i):
        return vm.reg_read(regs[i]) & U32

    def abi():
        return ABI(reg(2), reg(1), tuple((i, reg(i)) for i in SAVED))

    for r in fixture.ram:
        install(r.base, r.data, ram_perms)
    install(STACK, b'\xCC' * (TOP - STACK), ram_perms)
    for span in image.text:
        code_at(span.base, span.data)
    code_at(STOP, EBREAK)
    for pc in SERVICES:
        code_at(pc, RET)
    for base, page in pages.items():
        install(base, bytes(page), code_perms)

    initial = {i: 0x51600000 + i for i in range(1, 32)}
    initial.update({1: STOP, 2: TOP, 10: lane})
    for i, v in initial.items():
        vm.reg_write(regs[i], v)
    entry_abi = abi()

    events, edges = [], []
    tape = Tape(fixture.case.replies)
    previous = None
    continuation = None                    # (leaf PC, service, result, entry ABI)
    last_status = None
    refusal = None                         # set only on an observed returned lane-0 refusal
    step = 0                               # number of required selected PCs observed
    frame, prior = None, None              # pre-frame ABI, rolling in-body observation
    outcome, terminal_pc = None, None
    fault = None

    def edge(label, source, target, state=None):
        edges.append(Edge(label, source, target, abi() if state is None else state))

    def stop(label, pc, event):
        nonlocal outcome, terminal_pc
        events.append(event)
        outcome, terminal_pc = label, pc
        vm.emu_stop()

    def on_code(_vm, pc, _size, _user):
        nonlocal previous, continuation, last_status, refusal, step, frame, prior
        last, previous = previous, pc
        need(last is not None or pc == image.entry, 'did not start at the public entry')
        need(outcome is None, 'instruction after terminal boundary')
        if continuation is not None:
            leaf, service, result, entering = continuation
            need(last == leaf and pc == entering.ra, f'{service} did not execute its leaf return to ra')
            assert_abi(entering, abi(), f'{service} return')
            need(service != 'publish' or reg(10) == result, 'publisher a0 lost at return')
            events.append(return_event(service, result))
            edge(f'{service}-return', last, pc)
            continuation = None
            if service == 'publish':
                last_status = result
                if (native or candidate) and lane == 0 and result != 0:
                    refusal = result

        if candidate and last == image.entry:
            need(pc == BODY_ENTRY and jal_at(last, image.insn(last)) == (0, pc) and reg(10) == lane,
                 'candidate did not execute the public entry JAL x0 to the loaded body')
            assert_abi(entry_abi, abi(), 'public entry JAL')
            edge('public-detour', last, pc)

        # Locate the real helper prologue without inventing a symbol address. At
        # the next hook after its -80 adjustment we have the pre-adjustment ABI.
        if candidate and refusal is not None and step == 0:
            now = abi()
            if prior is not None:
                origin, before = prior
                if now.sp == before.sp - FRAME:
                    need(frame is None and image.in_body(origin) and image.in_body(last),
                         'ambiguous or out-of-body defer frame')
                    frame = before
                    edge('defer-frame', origin, last, before)
            prior = (last, now) if image.in_body(pc) else None

        if pc == DEFER_SITE:
            need(refusal is not None and step == 0, 'defer site without a returned lane-0 refusal')
            if native:
                need(last == NATIVE_REFUSE and reg(1) == NATIVE_JALS[PUBLISH] + 4 and reg(10) == refusal,
                     'native defer site not reached on the actual status branch')
                frame = entry_abi
            else:
                need(candidate and image.in_body(last) and last == image.defer_jump and
                     jal_at(last, image.insn(last)) == (0, DEFER_SITE),
                     'defer site not reached by the in-body JAL x0')
                need(frame is not None and reg(1) == frame.ra and
                     (frame.ra == STOP or image.in_body(frame.ra)), 'defer frame has no real return target')
            sp = reg(2)
            need(sp % 16 == 0 and STACK <= sp and sp == frame.sp - FRAME and reg(25) == 0,
                 'defer site requires an 80-byte native frame and s9 == 0')
            save = dict(frame.saved)
            save[1] = frame.ra
            for i, off in FRAME_SLOTS:
                need(word(sp + off, 4) == save[i], f'wrong defer frame slot for x{i} at sp+{off:#x}')
            edge('defer-site', last, pc)
            step = 1
        elif 0 < step < len(DEFER_PATH):
            need((last, pc) == DEFER_PATH[step - 1:step + 1],
                 f'wrong selected defer path: {last:#010x} -> {pc:#010x}')
            label = {DEFER_TAIL: 'selected-tail', TAIL_JUMP: 'lane0-fallthrough',
                     NATIVE_EPILOGUE: 'native-unwind'}.get(pc)
            if label:
                edge(label, last, pc)
            if pc == NATIVE_RET:
                assert_abi(frame, abi(), 'native defer epilogue')
            step += 1
        elif step == len(DEFER_PATH):
            need(last == NATIVE_RET and pc == frame.ra, 'native defer ret did not reach saved ra')
            assert_abi(frame, abi(), 'native defer return')
            edge('defer-return', last, pc)
            step += 1
        elif (DEFER_TAIL <= pc < DEFER_TAIL + len(TAIL_BYTES) or
              (candidate and NATIVE_EPILOGUE <= pc <= NATIVE_RET)):
            raise HarnessError('entered selected tail/epilogue outside the defer chain')

        if native and last == NATIVE_REFUSE and lane == 1:
            need(last_status not in (0, None) and pc == NATIVE_DROP1,
                 'lane 1 did not take the native drop branch after refusal')
            edge('lane1-refuse-branch', last, pc)

        if pc == STOP:
            need(not native or last == NATIVE_RET,
                 'native caller landing pad not reached via 0x8400a516 ret')
            need(image.insn(last) in (RET, CRET), 'public landing pad not reached via a real ret')
            need(refusal is None or step == len(DEFER_PATH) + 1,
                 'returned lane-0 refusal bypassed the real selected defer/unwind')
            assert_abi(entry_abi, abi(), 'public return')
            edge('public-return', last, pc)
            stop('returned', STOP, ('exit',))
            return

        if pc in SERVICES:
            service = SERVICES[pc]
            call = image.insn(last)
            entering = abi()
            ra, sp = entering.ra, entering.sp
            need(refusal is None, 'service entry after returned lane-0 refusal')
            need(image.caller_pc(last) and links_ra(call) and ra == last + len(call) and image.caller_pc(ra),
                 f'{service} not called from the body with a valid linked continuation')
            need(not native or (last == NATIVE_JALS[pc] and sp == TOP - FRAME),
                 f'{service} did not enter from the native JAL and frame')
            need(STACK <= sp < TOP and sp % 16 == 0, f'{service} stack ABI violation')
            if service == 'publish':
                need(sp + 4 <= TOP, 'ninth publisher argument is outside stack')
                args = (*(reg(i) for i in range(10, 18)), word(sp, 4))
            else:
                args = (reg(10),)
            events.append(('enter', service, *args))
            edge(f'{service}-entry', last, pc, entering)
            result = tape.take(service)
            if result is None:
                stop(f'pending-{service}', pc, ('pending', service))
                return
            for i in VOLATILE:
                vm.reg_write(regs[i], 0xDEAD0000 + i)
            if service == 'publish':
                vm.reg_write(regs[10], result)
            continuation = (pc, service, result, entering)
            # Do not assign PC or ra: Unicorn executes the RET installed here.
            return

        need(image.insn(pc), f'unexpected guest PC {pc:#010x}')

    def on_memory(_vm, op, a, n, value, _user):
        need(outcome is None, 'data transaction after terminal boundary')
        if STACK <= a and a + n <= TOP:
            return
        need(refusal is None, f'external data access after lane-0 refusal at {a:#010x}/{n}')
        need(n in (1, 2, 4) and a % n == 0 and any(r.covers(a, n) for r in fixture.ram),
             f'unexpected guest data access at {a:#010x}/{n}')
        if op == UC_MEM_READ:
            events.append(('r', a, n, word(a, n)))
        else:
            events.append(('w', a, n, value & ((1 << (8 * n)) - 1)))

    def guarded(callback):
        def hook(*args):
            nonlocal fault
            if fault is None:
                try:
                    callback(*args)
                    return
                except (HarnessError, UcError) as exc:
                    fault = exc
            vm.emu_stop()
        return hook

    vm.hook_add(UC_HOOK_CODE, guarded(on_code))
    vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, guarded(on_memory))
    try:
        vm.emu_start(image.entry, 0, count=instruction_limit)
    except UcError as exc:
        if fault is None:
            fault = exc
    pc = vm.reg_read(rv.UC_RISCV_REG_PC) & U32
    if fault is not None:
        raise HarnessError(f'{context} at {pc:#010x}: {fault}') from fault
    need(outcome is not None and pc == terminal_pc and continuation is None,
         f'{context}: no authorized terminal boundary (PC={pc:#010x}; limit={instruction_limit})')
    tape.finish()
    final = tuple(Region(r.base, bytes(vm.mem_read(r.base, len(r.data)))) for r in fixture.ram)
    return Trace(outcome, tuple(events), final, tuple(edges), entry_abi, abi(), pc)


def verify_case(fixture, *, native=None, candidate=None, instruction_limit=DEFAULT_LIMIT):
    """Check the golden memory/call timeline and terminal SRAM for each variant."""
    need(native is not None or candidate is not None, 'at least one admitted image is required')
    want = expected(fixture)
    traces = {}
    for name, image in (('native', native), ('candidate', candidate)):
        if image is not None:
            need(image.kind == name, f'wrong image kind for {name}')
            trace = run_guest(fixture, image, instruction_limit)
            assert_same(want, trace, f'{fixture.case.name}: {name} vs oracle')
            traces[name] = trace
    return traces


def verify_reoffer(*, native=None, candidate=None, instruction_limit=DEFAULT_LIMIT):
    """Retire a sibling, refuse the retained head, then retry and poll once more.

    Each variant's next invocation maps that variant's observed final SRAM. The
    only script change is publisher availability; registers/stack are fresh.
    """
    first = make_fixture(reoffer_case())
    traces = verify_case(first, native=native, candidate=candidate, instruction_limit=instruction_limit)
    images = dict(native=native, candidate=candidate)
    runs = {}
    for variant, trace in traces.items():
        fixture = first
        runs[variant] = [(fixture, trace)]
        for name, replies in REOFFER_FOLLOWUPS:
            fixture = after_return(fixture, trace, name, replies)
            trace = verify_case(fixture, instruction_limit=instruction_limit,
                                **{variant: images[variant]})[variant]
            runs[variant].append((fixture, trace))
    return runs


def report(image, fixture, trace, emit_json):
    if emit_json:
        print(json.dumps(dict(scope='offline controlled-leaf fixture', case=fixture.case.name,
                              lane=fixture.case.lane, image=image.kind, loader_view=image.view,
                              code_sha256=image.code_sha256, runtime_data_sha256=image.runtime_sha256,
                              receipt_sha256=image.receipt_sha256, outcome=trace.outcome,
                              terminal_pc=trace.terminal_pc, entry_abi=asdict(trace.entry_abi),
                              terminal_abi=asdict(trace.terminal_abi), calls=[asdict(c) for c in trace.calls],
                              initial_sram_sha256=sram_sha256(fixture.ram), final_sram_sha256=sram_sha256(trace.ram),
                              events=trace.events, edges=[asdict(e) for e in trace.edges])))
    else:
        print(f'{fixture.case.name} [{image.kind}]: {trace.outcome}; '
              f'{len(trace.calls)} leaf entries, {sum(c.returned for c in trace.calls)} leaf returns; '
              f'{len(trace.events)} events matched')


def main(argv=None):
    cases = {c.name: c for c in normal_cases()}
    names = (*cases, REOFFER)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mode', choices=('native', 'candidate', 'both'), default='both')
    p.add_argument('--primary-cache', help='existing primary_views cache (required receipt is local to primary_views)')
    p.add_argument('--stage-cache', help='existing stage_views cache (optional independent CODE overlay check in both mode)')
    p.add_argument('--case', action='append', choices=names, help='run only this case (repeatable)')
    p.add_argument('--list', action='store_true', help='list cases without loading images')
    p.add_argument('--json', action='store_true', help='JSON timelines and observed machine edges')
    args = p.parse_args(argv)
    if args.list:
        print('\n'.join(names))
        return 0
    try:
        if args.mode == 'native' and args.primary_cache is None:
            native, candidate = load_native(args.stage_cache), None
        else:
            native, candidate = load_primary(args.primary_cache, stage_cache=args.stage_cache)
        opts = dict(native=native if args.mode != 'candidate' else None,
                    candidate=candidate if args.mode != 'native' else None)
        for name in args.case or names:
            if name == REOFFER:
                runs = verify_reoffer(**opts)
            else:
                fixture = make_fixture(cases[name])
                runs = {variant: [(fixture, trace)] for variant, trace in verify_case(fixture, **opts).items()}
            for variant, records in runs.items():
                for fixture, trace in records:
                    report(opts[variant], fixture, trace, args.json)
    except (HarnessError, OSError) as exc:
        print(f'primary-rv32: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
