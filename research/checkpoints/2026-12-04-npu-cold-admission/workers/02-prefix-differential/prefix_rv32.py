#!/usr/bin/env python3
"""Offline RV32 cold-prefix differential; stops at the first actual gate entry."""
import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import subprocess
import sys

from prefix_contract import (
    BASE, BODY, CASES, CODE, DATA_WORDS, DETOUR, ENTRY, FILL, FRAME, GATE, JOIN,
    NATIVE_CALLS, NATIVE_DATA, NATIVE_WIDTHS, PAGE, PROLOGUE_PCS, RET, RETURN_PAD,
    SAVED, SERVICES, STACK, START, TOP, TX0, TX1, U32, PrefixError, abi,
    check_callback_return, check_gate_edge, check_join, check_timeline, frame_bytes,
    initial_regs, jump, need, width, word,
)
from prefix_images import body_widths, digest, load_images

DEFAULT_LIMIT = 4096
DEFAULT_CHECKPOINT = Path('research/checkpoints/2026-12-04-npu-cold-admission')


@dataclass(frozen=True)
class At:
    pc: int
    raw: bytes
    regs: tuple

    def jump(self):
        return jump(self.pc, self.raw, self.regs)

    @property
    def next_pc(self):
        return self.pc + len(self.raw)


@dataclass(frozen=True)
class Pending:
    entry: At
    service: str
    ordinal: int
    clobbers: dict


def with_words(blob, base, updates):
    out = bytearray(blob)
    for addr, v in updates.items():
        off = addr - base
        need(0 <= off and off + 4 <= len(out), f'test word outside DATA: {addr:#x}')
        out[off:off + 4] = word(v)
    return bytes(out)


def require_sp(sp):
    need(STACK <= sp <= FRAME and sp % 16 == 0, f'bad helper/bridge stack: {sp:#x}')


def check_link(source, target, rd):
    need(source is not None and source.jump() == (rd, target.pc), 'expected an actual firmware jump edge')
    after = list(source.regs)
    if rd:
        after[rd] = source.next_pc
    need(tuple(after) == target.regs, 'transfer did not have the decoded link/ABI effect')


def check_internal_return(call, here):
    need(here.pc == here.regs[1] == call.next_pc and here.regs[2] == call.regs[2]
         and all(here.regs[i] == call.regs[i] for i in SAVED), 'in-body function did not restore its ABI')


def run_guest(case, image, instruction_limit=DEFAULT_LIMIT):
    """Use a fresh VM per image/case. Only the designated helper edges are modeled."""
    try:
        from unicorn import (
            Uc, UcError, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE,
            UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ, UC_MEM_WRITE,
            UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC,
        )
        from unicorn import riscv_const as rv
    except ImportError as exc:
        raise PrefixError('execution requires Unicorn 2 with RV32 support') from exc
    need(instruction_limit > 0, 'instruction limit must be positive')
    need(image.variant in ('selected', 'primary', 'cold'), 'not a loader-bound variant')
    native = image.variant != 'cold'
    body = {} if native else body_widths(image.code[BODY - CODE:BODY - CODE + image.body_bytes])
    widths = NATIVE_WIDTHS if native else {**{pc: NATIVE_WIDTHS[pc] for pc in (*PROLOGUE_PCS, DETOUR, JOIN)}, **body}
    vm = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    regs = tuple(getattr(rv, f'UC_RISCV_REG_X{i}') for i in range(32))
    rw = UC_PROT_READ | UC_PROT_WRITE
    rx = UC_PROT_READ | UC_PROT_EXEC
    maps = []

    def install(base, blob, permissions):
        end = base + ((len(blob) + PAGE - 1) & -PAGE)
        need(base % PAGE == 0 and 0 <= base < end <= 1 << 32 and
             not any(base < hi and lo < end for lo, hi in maps), f'invalid or overlapping mapping at {base:#x}')
        maps.append((base, end))
        vm.mem_map(base, end - base, rw)
        vm.mem_write(base, blob)
        vm.mem_protect(base, end - base, permissions)

    def read(addr, size):
        return bytes(vm.mem_read(addr, size))

    def u32(addr, size=4):
        return int.from_bytes(read(addr, size), 'little')

    def reg(index):
        return vm.reg_read(regs[index]) & U32

    def current_pc():
        return vm.reg_read(rv.UC_RISCV_REG_PC) & U32

    # Install the exact admitted CODE and DATA first. Only SRAM fixture words
    # are seeded; there is no overlay/stub within the mapped firmware CODE.
    install(CODE, image.code, rx)
    install(image.data_base, image.data, rw)
    install(STACK, bytes([FILL]) * (TOP - STACK), rw)
    install(RETURN_PAD, RET, rx)
    loaded_words = {addr: u32(addr) for addr in DATA_WORDS}
    for addr, v in case.seeds().items():
        vm.mem_write(addr, word(v))
    seeded_words = {addr: u32(addr) for addr in DATA_WORDS}
    initial = initial_regs(case)
    for i in range(1, 32):
        vm.reg_write(regs[i], initial[i])

    events, instructions, edges, stack_writes, internal = [], [], [], [], []
    plan = case.plan()
    ordinal = body_calls = 0
    last = site = pending = fault = last_return = None
    opening_frame = None
    pause = None

    def edge(kind, source, target, **details):
        edges.append(dict(kind=kind, source=source.pc, source_bytes=source.raw.hex(), target=target.pc,
                          abi=asdict(abi(target.regs)), s0=target.regs[8], a0=target.regs[10], **details))

    def on_code(_vm, pc, _size, _user):
        nonlocal last, site, pending, pause, ordinal, last_return, opening_frame, body_calls
        need(pause is None and len(instructions) < instruction_limit, 'unexpected execution after stop or instruction budget')
        need(pc in widths or pc in SERVICES or pc in (GATE, RETURN_PAD), f'unexpected PC {pc:#010x}')
        n = width(read(pc, 2))
        need(pc not in widths or n == widths[pc], 'instruction width differs from bound CODE')
        raw = read(pc, n)
        here = At(pc, raw, tuple(reg(i) for i in range(32)))
        prev, last = last, here
        mark = ('gate-not-run' if pc == GATE else 'helper-not-run' if pc in SERVICES
                else 'fixture-ret' if pc == RETURN_PAD else 'firmware')
        instructions.append(dict(pc=pc, size=n, bytes=raw.hex(), kind=mark))
        need(here.regs[3:5] == initial[3:5], 'fixed gp/tp changed')

        # The instruction immediately after e37a is only allowed to be the
        # selected gate target. Stop in its pre-instruction code hook.
        if site is not None:
            need(prev is site and pending is None, 'unexpected activity after e37a')
            check_gate_edge(site.raw, site.regs, here.regs, pc)
            check_join(initial, here.regs, read(FRAME, 16), case.final_a0)
            edge('selected-gate-entry', site, here)
            pause = 'gate'
            vm.emu_stop()
            return
        need(pc != GATE, 'unsolicited gate entry')

        if opening_frame is None:
            order = (*PROLOGUE_PCS, DETOUR)
            k = len(instructions) - 1
            need(k < len(order) and pc == order[k], 'did not execute the original prologue in order')
            want = (0, initial[1], TOP if k == 0 else FRAME, *initial[3:])
            need(here.regs == want, 'wrong register state during public prologue')
            if pc == DETOUR:
                need(stack_writes == [(ENTRY + 2, FRAME + 12, initial[1]), (ENTRY + 4, FRAME + 8, initial[8])],
                     'missing or wrong public frame stores')
                opening_frame = read(FRAME, 16)
                need(opening_frame == frame_bytes(initial), 'wrong public frame bytes at e336')
            return
        need(pc not in (*PROLOGUE_PCS, DETOUR), 're-entered the public prologue/detour')
        if not native and prev.pc == DETOUR:
            need(pc == BODY and prev.jump() in ((0, BODY), (1, BODY)), 'cold did not take its e336 detour')
            check_link(prev, here, prev.jump()[0])
            edge('public-detour', prev, here)

        if pc == RETURN_PAD:
            need(pending is not None and prev is pending.entry and raw == RET, 'unrequested fixture RET')
            check_callback_return(pending.entry.regs, here.regs, pending.clobbers)
            edge('fixture-dispatch-not-firmware', prev, here, service=pending.service, ordinal=pending.ordinal)
            return  # Execute the private RET; the next hook must observe the real linked continuation.
        if pending is not None:
            need(prev.pc == RETURN_PAD and pc == pending.entry.regs[1], 'helper RET did not reach its linked continuation')
            check_link(prev, here, 0)
            check_callback_return(pending.entry.regs, here.regs, pending.clobbers)
            events.append(('return', pending.service, here.regs[10]))
            edge('helper-return', prev, here, service=pending.service, ordinal=pending.ordinal)
            last_return = (pending.service, here.regs[10])
            pending = None

        if internal and pc == internal[-1].next_pc:
            check_link(prev, here, 0)
            check_internal_return(internal.pop(), here)
            edge('in-body-return', prev, here)
        if prev.pc in body and pc in body and prev.jump() == (1, pc):
            check_link(prev, here, 1)
            require_sp(here.regs[2])
            need(prev.next_pc in body, 'in-body call linked outside the candidate')
            internal.append(prev)
            body_calls += 1
            edge('in-body-call', prev, here)

        if pc in SERVICES:
            svc = SERVICES[pc]
            need(ordinal < len(plan) and svc == plan[ordinal][0], f'unexpected helper {svc} (call {ordinal + 1})')
            require_sp(here.regs[2])
            need(read(FRAME, 16) == opening_frame, 'helper saw a changed original frame')
            if native:
                need(NATIVE_CALLS.get(prev.pc) == svc and here.regs[2] == FRAME, f'{svc} not called by its native JAL/frame')
                check_link(prev, here, 1)
                need(here.regs[8] == (initial[8] if svc == 'first' else BASE), 'native helper-entry s0 timing differs')
                need(all(here.regs[i] == initial[i] for i in SAVED if i != 8), 'native helper entry changed saved state')
            else:
                need(prev.pc in body and here.regs[1] in body, 'helper not linked to the resident candidate')
                if prev.jump() == (1, pc):
                    check_link(prev, here, 1)
                else:
                    # Compilers may tail-transfer (especially w17_rx_init).
                    # Require a live, observed in-body caller and restored ABI.
                    check_link(prev, here, 0)
                    need(internal and here.regs[1] == internal[-1].next_pc, 'helper tail-transfer lacks a live caller link')
                    check_internal_return(internal[-1], At(here.regs[1], here.raw, here.regs))
            args = here.regs[10:13] if svc in ('diag', 'lookup') else ()
            result = plan[ordinal][1]
            ordinal += 1
            events.append(('enter', svc, *args))
            edge('helper-entry', prev, here, service=svc, ordinal=ordinal, arguments=args)
            pending = Pending(here, svc, ordinal, case.clobber(ordinal, result))
            pause = 'helper'
            vm.emu_stop()
            return

        if pc == JOIN:
            need(last_return == ('rx_init', case.final_a0) and ordinal == len(plan), 'e37a before the observed final helper return')
            if native:
                need(prev.pc == RETURN_PAD, 'native e37a is not the final helper continuation')
            else:
                need(prev.pc in body and len(prev.raw) == 4 and prev.raw[0] & 0x7F == 0x6F,
                     'cold rejoin did not come from an in-body JAL')
                check_link(prev, here, 0)
                need(body_calls > 0 and not internal, 'cold did not execute and unwind its in-body call')
                edge('cold-no-link-rejoin', prev, here)
            check_timeline(case, events)
            check_join(initial, here.regs, read(FRAME, 16), last_return[1])
            check_gate_edge(raw, here.regs, (here.regs[0], JOIN + 4, *here.regs[2:]), GATE)
            site = here  # The only gate-related instruction we let the CPU execute.

    def on_memory(_vm, op, addr, size, value, _user):
        need(last is not None and pause is None and site is None and pending is None, 'DATA access outside executing prefix')
        need(op in (UC_MEM_READ, UC_MEM_WRITE), 'unexpected memory hook operation')
        if STACK <= addr and addr + size <= TOP:
            sp = reg(2)
            need(STACK <= sp <= addr and size in (1, 2, 4) and addr % size == 0, 'invalid stack access')
            if op == UC_MEM_WRITE and addr + size > FRAME:
                allowed = {ENTRY + 2: (FRAME + 12, initial[1]), ENTRY + 4: (FRAME + 8, initial[8])}
                w = value & U32
                need(opening_frame is None and size == 4 and allowed.get(last.pc) == (addr, w),
                     'original frame modified outside the public prologue')
                stack_writes.append((last.pc, addr, w))
            return
        kind = 'r' if op == UC_MEM_READ else 'w'
        need(opening_frame is not None and size == 4 and
             ((kind == 'r' and addr == BASE) or (kind == 'w' and addr in (TX0, TX1))),
             f'unexpected guest DATA {kind} {addr:#010x}/{size}')
        if native:
            need(NATIVE_DATA.get(last.pc) == (kind, addr), 'extra or misdirected native DATA access')
        events.append((kind, addr, size, u32(addr, size) if kind == 'r' else value & U32))

    def guarded(hook):
        def callback(*args):
            nonlocal fault
            if fault is None:
                try:
                    hook(*args)
                    return
                except Exception as exc:
                    fault = exc
            vm.emu_stop()
        return callback

    vm.hook_add(UC_HOOK_CODE, guarded(on_code))
    vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, guarded(on_memory))
    resume = ENTRY
    label = f'{case.name}/{image.variant}'
    while True:
        budget = instruction_limit - len(instructions)
        need(budget > 0, f'{label}: instruction budget exhausted')
        pause = None
        try:
            vm.emu_start(resume, 0, count=budget)
        except UcError as exc:
            if fault is None:
                fault = exc
        pc = current_pc()
        if fault is not None:
            raise PrefixError(f'{label} at {pc:#010x}: {fault}') from fault
        if pause == 'gate':
            need(pc == GATE and last.pc == GATE and pending is None, 'did not stop before the first gate instruction')
            break
        need(pause == 'helper' and pending is not None and pc == pending.entry.pc,
             f'{label}: unapproved stop at {pc:#010x} (limit {instruction_limit})')
        # Host response: update the *one* mutable cell while stopped at the
        # helper, then emulate a machine RET on the fixture page, not at a
        # patched helper address. Neither the gate nor its return is modeled.
        cell = case.cell(pending.ordinal)
        vm.mem_write(BASE, word(cell))
        events.append(('callback-write', BASE, 4, u32(BASE)))
        for index, value in pending.clobbers.items():
            vm.reg_write(regs[index], value)
        resume = RETURN_PAD

    final_data = read(image.data_base, len(image.data))
    need(final_data == with_words(image.data, image.data_base, case.final_words()), f'{label}: wrong final DATA bytes')
    final_words = {addr: u32(addr) for addr in DATA_WORDS}
    need(final_words[START] == loaded_words[START], 'native start word changed')
    return dict(scope='offline prefix with controlled helper replies, pre-gate-body stop', case=case.name,
                variant=image.variant, code_sha256=digest(image.code), runtime_data_sha256=digest(image.data),
                receipt_sha256=image.receipt_sha256, data_base=image.data_base, data_base_basis=image.data_base_basis,
                body_bytes=image.body_bytes, body_basis=image.body_basis, terminal_pc=GATE,
                caller_abi=asdict(abi(initial)), gate_site_abi=asdict(abi(site.regs)), gate_entry_abi=asdict(abi(last.regs)),
                frame_at_e336=opening_frame.hex(), frame_at_stop=read(FRAME, 16).hex(), frame_sp=FRAME,
                frame_stores=stack_writes, final_a0=last.regs[10], loaded_words=loaded_words,
                seeded_words=seeded_words, final_words=final_words, events=tuple(events), instructions=instructions, edges=edges)


def helper_s0_delta(reference, trial):
    def observed(trace):
        return [(e['ordinal'], e['service'], e['s0']) for e in trace['edges'] if e['kind'] == 'helper-entry']
    out = []
    for (i, service, native_s0), (j, other, trial_s0) in zip(observed(reference), observed(trial), strict=True):
        need((i, service) == (j, other), 'incomparable helper-entry traces')
        if native_s0 != trial_s0:
            out.append(dict(ordinal=i, helper=service, native_s0=native_s0, trial_s0=trial_s0))
    return out


def report(trace, as_json):
    if as_json:
        print(json.dumps(trace, sort_keys=True))
        return
    observed = {r['pc']: r['bytes'] for r in trace['instructions']}
    returns = sum(e['kind'] == 'helper-return' for e in trace['edges'])
    print(f"{trace['case']} [{trace['variant']}]: e336={observed[DETOUR]}, e37a={observed[JOIN]}, "
          f"stop-before {GATE:#010x}; {returns} helper returns, final a0={trace['final_a0']:#010x}")
    for d in trace.get('helper_s0_delta_vs_primary', []):
        print(f"  incoming s0 differs at {d['ordinal']}:{d['helper']} "
              f"({d['native_s0']:#010x} native, {d['trial_s0']:#010x} cold); opaque helper context unproved")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--checkpoint', type=Path, default=DEFAULT_CHECKPOINT)
    p.add_argument('--primary-cache', type=Path, help='read-only primary_views cache, instead of rebuilding parents')
    p.add_argument('--tmp-dir', default='/dev/shm', help='private scratch parent for loader runs')
    p.add_argument('--data-base', type=lambda s: int(s, 0), help='checked loader DATA VA if image.DATA is unavailable')
    p.add_argument('--case', action='append', choices=tuple(CASES), help='repeatable; default is all four')
    p.add_argument('--list', action='store_true', help='list cases without loading images or importing Unicorn')
    p.add_argument('--json', action='store_true', help='emit one observed trace object per case and view')
    p.add_argument('--instruction-limit', type=int, default=DEFAULT_LIMIT)
    p.add_argument('--strict-helper-s0', action='store_true', help='fail on any incoming cold helper s0 difference')
    args = p.parse_args(argv)
    if args.list:
        print('\n'.join(CASES))
        return 0
    try:
        need(args.instruction_limit > 0, 'instruction limit must be positive')
        images = load_images(args.checkpoint, args.primary_cache, args.tmp_dir, args.data_base)
        for name in args.case or CASES:
            selected, primary, cold = (run_guest(CASES[name], i, args.instruction_limit) for i in images)
            need(selected['events'] == primary['events'] == cold['events'], 'cross-view callback/DATA sequence differs')
            cold['helper_s0_delta_vs_primary'] = helper_s0_delta(primary, cold)
            for trace in (selected, primary, cold):
                report(trace, args.json)
            need(not args.strict_helper_s0 or not cold['helper_s0_delta_vs_primary'], 'cold helper s0 differs from native')
    except (OSError, ValueError, ImportError, KeyError, AttributeError, TypeError, subprocess.SubprocessError) as exc:
        print(f'prefix-rv32: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
