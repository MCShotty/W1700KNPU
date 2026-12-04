#!/usr/bin/env python3
"""Offline selected/primary vs stock audit. Emits JSON evidence, never an image."""
import argparse
from collections import deque
import json

from gate_inputs import (AFTER, BEFORE, CODE, COLD, GATE, SITE, STOCK_RING, bind_gate,
                         bind_views, cache_views, extent, read_local, sha, stock_projection)
from gate_rv import (A0, ARG, BRANCHES, FRAME, FULL_FENCE, LINK, MASK, RA, SP, X0,
                     Image, Origin, Ptr, State, Word, add, jump, need, step)

MAIN, WRAPPER, WEND, CONT, DIAG = 0x84000164, 0x8400e330, 0x8400e3f4, SITE + 4, 0x840048f4
MMIO = (0x1ec0d0a0, 0x1ec0d0b0, 0x1ec0d180, 0x1ec0d190, 0x1ec0d0a4, 0x1ec0d0b4)
CACHE = (0x3e904718, 0x3e904714, 0x3e904710, 0x3e90470c, 0x3e904728, 0x3e904724)
FEATURE, START = 0x3e90472c, 0x3e904708
CONTROL = BRANCHES | {'jal', 'jalr'}


def show(x):
    if isinstance(x, Ptr):
        return {'relative_to': x.space, 'offset': x.off}
    if isinstance(x, Word):
        return {'source_read_pc': x.origin.pc, 'source_address': show(x.origin.address),
                'sample_call_pc': x.origin.sample_call, 'shift': x.delta, 'mask': x.mask, 'or': x.ones}
    return x


def effects(trace):
    return [dict(e.insn.row(), effect=e.kind, address=show(e.addr), width_bytes=e.width, value=show(e.value))
            for e in trace]


def expect(i, op, args, label, size=None):
    need((i.op, i.args) == (op, args) and (size is None or i.size == size),
         f'{label} at {i.pc:#x}: {i.op}{i.args}, expected {op}{args}')
    return i


def gate_site(img, target):
    i = expect(img.at(SITE), 'jal', (RA, target), 'cold-call JAL/link', 4)
    need(i.row()['bytes_le'] == (BEFORE if target == STOCK_RING else AFTER) and i.end == CONT,
         'cold-call word or continuation differs')
    return dict(i.row(), code_offset=SITE - CODE, target=target, link=i.end)


def slice_data(img, a, b, argument=None):
    s, trace = State(argument), []
    for i in img.span(a, b).values():
        step(i, s, trace)
    return s, trace


def written(trace):
    return [(e.addr, e.width, e.value) for e in trace if e.kind == 'write']


def native_post(img):
    # s2: decode both normal continuations, without invoking the diag helper.
    branch = expect(img.at(CONT), 'bne', (A0, X0, 0x8400e3e6), 'after-gate diagnostic branch', 2)
    expect(img.at(0x8400e380), 'lw', (8, SP, 8), 'restore wrapper s0', 2)
    expect(img.at(0x8400e382), 'lw', (RA, SP, 12), 'restore wrapper caller link', 2)
    _, start = slice_data(img, 0x8400e384, 0x8400e38e)
    need(len(start) == 1 and written(start) == [(START, 4, 1)], 'native start store address/width/value')
    expect(img.at(0x8400e39e), 'addi', (SP, SP, 16), 'restore wrapper SP', 2)
    tail = expect(img.at(0x8400e3a0), 'jal', (X0, DIAG), 'finish diagnostic tail jump', 4)
    error = expect(img.at(0x8400e3ee), 'jal', (RA, DIAG), 'after-gate diagnostic call', 4)
    rejoin = expect(img.at(error.end), 'jal', (X0, branch.end), 'after-gate diagnostic rejoin', 2)
    es, et = slice_data(img, 0x8400e3e6, error.pc)
    fs, ft = slice_data(img, 0x8400e38e, 0x8400e39e)
    need(not et and not ft and es.regs[A0] == 0x8401cd7c and fs.regs[10:12] == [0x8401cdac, 0x8401c390],
         'native post-gate diagnostic AUIPC/ADDI arguments')
    return {'branch': branch.row(), 'if_zero': branch.end, 'if_nonzero': branch.args[2],
            'start': effects(start)[0], 'error_call': dict(error.row(), format_address=es.regs[A0]),
            'error_normal_return': rejoin.row(), 'finish_tail': dict(tail.row(), rom_args=fs.regs[10:12])}


def wrapper(img, target):
    mapping = gate_site(img, target)
    post = native_post(img)
    ins = img.span(WRAPPER, WEND)
    for pc, op, args in (
        (WRAPPER, 'addi', (SP, SP, -16)), (WRAPPER + 2, 'sw', (RA, SP, 12)),
        (WRAPPER + 4, 'sw', (8, SP, 8)),
    ):
        expect(img.at(pc), op, args, 'wrapper prologue', 2)
    main = img.span(MAIN, 0x84000174)
    main_calls = [(0x84000168, 0x84005296), (0x8400016c, 0x84004e76), (0x84000170, WRAPPER)]
    for pc, dest in main_calls:
        expect(main[pc], 'jal', (RA, dest), 'core0_main direct call', 4)
    s0, fx = slice_data(img, 0x8400e33a, 0x8400e342)
    need(s0.regs[8] == 0x3e9030fc and not fx, 'native lookup base pointer s0')
    calls = {0xe336: 0x8400d1a0, 0xe342: 0x8400d1d4, 0xe34c: 0x8400fab2, 0xe360: 0x8400fab2,
             0xe36e: 0x8400a3bc, 0xe372: 0x8400981c, 0xe376: 0x84009fc8, 0xe37a: target,
             0xe3b6: DIAG, 0xe3c0: 0x8400fab2, 0xe3e0: DIAG, 0xe3ee: DIAG}
    for pc, dest in calls.items():
        expect(ins[CODE + pc], 'jal', (RA, dest), 'native wrapper call', 4)
    edges = {0xe358: ('beq', (A0, X0, 0x8400e3a4)), 0xe36c: ('beq', (A0, X0, 0x8400e3ce)),
             0xe37e: ('bne', (A0, X0, 0x8400e3e6)), 0xe3cc: ('bne', (A0, X0, 0x8400e36e)),
             0xe3e4: ('jal', (X0, 0x8400e36e)), 0xe3f2: ('jal', (X0, 0x8400e380)),
             0xe3a0: ('jal', (X0, DIAG))}
    for pc, (op, args) in edges.items():
        expect(ins[CODE + pc], op, args, 'native wrapper edge', 4 if pc == 0xe3a0 else 2)
    need({p - CODE for p, i in ins.items() if i.op in CONTROL} == calls.keys() | edges.keys(),
         'unexpected wrapper control instruction')
    lookups = []
    for pc, selector, cache in ((0xe346, 3, 0x3e9021ec), (0xe35a, 4, 0x3e90459c), (0xe3ba, 4, 0x3e90459c)):
        a = CODE + pc
        expect(ins[a], 'lw', (A0, 8, 0), 'lookup input', 2)
        expect(ins[a+2], 'addi', (12, X0, selector), 'lookup selector', 2)
        expect(ins[a+4], 'addi', (11, X0, 1), 'lookup constant', 2)
        ret = ins[a+6].end
        _, fx = slice_data(img, ret, ret + 8, ARG)  # abstract lookup a0 result
        need(len(fx) == 1 and written(fx) == [(cache, 4, ARG)], 'native lookup result store')
        lookups.append({'input_load_pc': a, 'selector': selector, 'call_pc': a + 6,
                        'result_store_pc': fx[0].insn.pc, 'result_address': cache})
    prefix_diags = []
    for a, b, fmt in ((0x8400e3a4, 0x8400e3b6, 0x8401cd1c), (0x8400e3ce, 0x8400e3e0, 0x8401cd4c)):
        s, fx = slice_data(img, a, b)
        need(s.regs[10:13] == [fmt, 0x8401c370, 0] and not fx, 'prefix diagnostic ROM arguments')
        prefix_diags.append({'pc': b, 'rom_args': s.regs[10:13]})
    return {'core0_main_calls': [main[p].row() for p, _ in main_calls], 'wrapper_caller_link': main[0x84000170].end,
            'gate_call': mapping, 'after_gate': post, 'lookup_base_address': s0.regs[8], 'lookups': lookups,
            'prefix_diagnostics': prefix_diags, 'wrapper_control': [i.row() for i in ins.values() if i.op in CONTROL]}


def linear_leaf(img, start, end, argument=None, poll=None, zero=False):
    s, trace, ret = State(argument), [], None
    poll = poll or {}
    for i in img.span(start, end).values():
        if i.pc in poll:
            expect(i, 'beq', poll[i.pc], 'stock poll loop', 2)
            continue  # list the fall-through body effects; do not supply a poll value
        if i.op in CONTROL:
            need(i.op == 'jalr' and jump(i, s) == (X0, LINK) and i.end == end and s.regs[SP] == FRAME,
                 f'leaf return/link or control shape at {i.pc:#x}')
            ret = i
        else:
            step(i, s, trace)
    need(ret is not None and (not zero or s.regs[A0] == 0), 'leaf return missing or nonzero')
    return trace, ret


def alias(v):
    return Word(v.origin, mask=0x3fffffff, ones=0x40000000)


def reads(trace):
    return [e for e in trace if e.kind == 'read']


def stock_ring(img):
    poll = {0x8400f83a: (14, X0, 0x8400f836), 0x8400f888: (15, X0, 0x8400f880)}
    trace, ret = linear_leaf(img, STOCK_RING, img.at(0x8400f8bc).end, poll=poll, zero=True)
    r = reads(trace)
    need([(e.addr, e.width) for e in r] == [(MMIO[j], 4) for j in (1, 0, 1, 4, 5, 3, 2, 3)]
         and (r[0].insn.pc, r[0].insn.args[0], r[5].insn.pc, r[5].insn.args[0]) == (0x8400f836, 14, 0x8400f880, 15),
         'stock ring MMIO reads/poll sources')
    need(written(trace) == [(CACHE[1], 4, alias(r[2].value)), (CACHE[0], 4, alias(r[1].value)),
                            (CACHE[4], 4, r[3].value), (CACHE[5], 4, r[4].value),
                            (CACHE[2], 4, alias(r[6].value)), (FEATURE, 1, 1), (CACHE[3], 4, alias(r[7].value))]
         and not any(e.kind == 'fence' for e in trace), 'stock cache/feature schedule or provenance')
    return {'polls': [img.at(p).row() for p in poll], 'in_leaf_order': effects(trace),
            'return': dict(ret.row(), link=CONT, a0=0)}, ret.end


def sample_leaf(img, start, end):
    trace, ret = linear_leaf(img, start, end, ARG)
    r = reads(trace)
    need([(e.addr, e.width) for e in r] == [(a, 4) for a in MMIO], 'selected sample MMIO reads')
    stores = written(trace)
    need(len(stores) == 6 and all((add(ARG, 4 * j), 4, e.value) in stores for j, e in enumerate(r)),
         'selected sample snapshot stores/provenance')
    fences = [e for e in trace if e.kind == 'fence']
    need(len(fences) == 1 and fences[0] == trace[-1] and fences[0].value == FULL_FENCE,
         'selected sample fence iorw,iorw')
    return trace, ret


def publish_leaf(img, start, end):
    trace, ret = linear_leaf(img, start, end, ARG)
    r = reads(trace)
    ordered_slots = [next((e for e in r if e.addr == add(ARG, 4*j) and e.width == 4), None) for j in range(6)]
    need(len(r) == 6 and all(ordered_slots), 'selected publish snapshot loads')
    body = [e for e in trace if e.kind != 'read']
    expected = [(CACHE[j], 4, alias(e.value) if j < 4 else e.value) for j, e in enumerate(ordered_slots)]
    need(len(body) == 8 and all(e.kind == 'write' for e in body[:6]) and written(body[:6]) == expected,
         'selected publish six ordered cache stores/provenance')
    need(body[6].kind == 'fence' and body[6].value == FULL_FENCE, 'selected publish fence iorw,iorw/order')
    need(written(body[7:]) == [(FEATURE, 1, 1)], 'selected publish feature byte/order')
    return trace, ret


def gate_entry(gate, sampled):
    """Over-approximate branches. Summarize only named, linked call targets."""
    img = gate.code
    _, entry, end = gate.funcs[GATE]
    insns = img.span(entry, end)
    destinations = [(a, k) for k, (_, a, _) in gate.funcs.items() if k != GATE] + [(a, k) for k, a in gate.externals.items()]
    names = dict(destinations)
    need(len(names) == len(destinations), 'ambiguous gate call targets')
    state, work = {entry: State()}, deque([entry])
    callsites, returns, branches = {}, set(), {}

    def forward(pc, s):
        need(pc in insns, f'gate CFG edge outside function or not at boundary: {pc:#x}')
        if pc not in state:
            state[pc] = s.fork()
            work.append(pc)
        elif state[pc].merge(s):
            work.append(pc)

    while work:
        pc = work.popleft()
        i, s = insns[pc], state[pc].fork()
        if i.op in BRANCHES:
            branches[pc] = (i.end, i.args[2])
            forward(i.end, s)
            forward(i.args[2], s)
            continue
        if i.op in ('jal', 'jalr'):
            rd, target = jump(i, s)
            if rd == X0 and target == LINK and i.op == 'jalr':
                need(s.regs[SP] == FRAME and s.regs[A0] == 0, f'gate return SP/a0 at {pc:#x}')
                returns.add(pc)
                continue
            if rd == X0:
                need(isinstance(target, int), f'gate return/link or jump target at {pc:#x}')
                forward(target, s)
                continue
            need(rd == RA and target in names, f'unresolved/unmodeled gate call at {pc:#x} -> {target!r}')
            role = names[target]
            callsites[pc] = (role, target)
            r = s.regs
            if role == 'sample':
                for j, e in enumerate(sampled):
                    s.stack_write(add(r[A0], j*4), 4, Word(Origin(e.insn.pc, e.addr, pc)), pc)
            elif role == 'npu_barrier_poll':
                s.stack_write(r[12], 4, None, pc)  # possible epoch output, never a synthetic epoch value
            elif role == 'memcpy':
                need(r[12] == 24, f'unmodeled memcpy size at {pc:#x}')
                a, b = (s.frame_range(r[k], 24, pc) for k in (10, 11))
                need(abs(a - b) >= 24, f'overlapping snapshot copy at {pc:#x}')
                values = [s.stack_read(add(r[11], j*4), 4, pc) for j in range(6)]
                for j, v in enumerate(values):
                    s.stack_write(add(r[10], j*4), 4, v, pc)
            s.public_call()
        else:
            step(i, s)
        forward(i.end, s)

    need(returns, 'gate has no recovered normal return')
    publication = []
    for pc, (role, _) in sorted(callsites.items()):
        if role != 'publish':
            continue
        s = state[pc]
        addr = s.regs[A0]
        values = [s.stack_read(add(addr, j*4), 4, pc) for j in range(6)]
        call = values[0].origin.sample_call if isinstance(values[0], Word) else None
        need(call in callsites and callsites[call][0] == 'sample' and
             values == [Word(Origin(e.insn.pc, e.addr, call)) for e in sampled],
             f'gate publish argument lacks common sample provenance at {pc:#x}')
        publication.append({'publish_call_pc': pc, 'snapshot': show(addr), 'fields': [show(v) for v in values]})
    need(publication, 'gate has no recovered publish call')
    return {
        'scope': 'branch over-approximation; only normal-return ABI edges for opaque calls',
        'calls': [dict(insns[pc].row(), target=a, callee=k, normal_continuation=insns[pc].end)
                  for pc, (k, a) in sorted(callsites.items())],
        'branches': [dict(insns[pc].row(), fallthrough=a, taken=b) for pc, (a, b) in sorted(branches.items())],
        'status_instruction_sites': [insns[pc].row() for pc in sorted(state) if insns[pc].op == 'csr'],
        'publication_flow': publication,
        'normal_returns': [dict(insns[pc].row(), link=CONT, a0=0, restores_entry_sp=True) for pc in sorted(returns)],
    }


def analyze_gate(gate):
    sr, sret = sample_leaf(gate.code, *gate.funcs['sample'][1:])
    pr, pret = publish_leaf(gate.code, *gate.funcs['publish'][1:])
    return {'binding': gate.proof, 'entry': gate_entry(gate, reads(sr)),
            'sample': {'in_leaf_order': effects(sr), 'return': sret.row()},
            'publish': {'in_leaf_order': effects(pr), 'return': pret.row()}}


def audit(views, manifest, elf_bytes):
    bound = bind_views(views)
    selected, primary = (Image(pair[0], CODE) for pair in views)
    stock = stock_projection(selected, manifest)
    gate = bind_gate(selected, primary, manifest, elf_bytes)
    ring, end = stock_ring(stock)
    equal = []
    for a, b in ((MAIN, 0x84000188), (WRAPPER, SITE), (CONT, WEND), (STOCK_RING, end)):
        blob = stock.read(a, b-a)
        need(selected.read(a, b-a) == primary.read(a, b-a) == blob, f'native byte equality [{a:#x}, {b:#x})')
        equal.append(extent(blob, a))
    return {
        'evidence_kind': 'static RV32 CODE; paired runtime DATA hashed only; no hardware observation',
        'publications': bound, 'stock_code_projection': extent(stock.data, CODE), 'identical_native_spans': equal,
        'wrappers': {k: wrapper(i, t) for k, i, t in
                     (('stock', stock, STOCK_RING), ('selected', selected, COLD), ('primary', primary, COLD))},
        'stock_ring': ring, 'selected_gate_also_in_primary': analyze_gate(gate),
    }


def add_input_args(parser):
    parser.add_argument('--cache', required=True, help='existing primary_views cache (selected, primary)')
    parser.add_argument('--selected-manifest', required=True, help='local selected assembly manifest, not PRIMARY_PAIR.json')
    parser.add_argument('--gate-elf', required=True, help='local linked cold-rings component ELF')


def local_inputs(args):
    raw = read_local(args.selected_manifest, 4 << 20)
    return (cache_views(args.cache), json.loads(raw), read_local(args.gate_elf, 16 << 20)), sha(raw)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    add_input_args(p)
    args = p.parse_args()
    try:
        inputs, manifest_sha = local_inputs(args)
        report = audit(*inputs)
    except (ValueError, KeyError, OSError, TypeError, AttributeError, ImportError) as exc:
        p.exit(1, f'audit refused: {exc}\n')
    report['selected_manifest_file_sha256_observed'] = manifest_sha
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
