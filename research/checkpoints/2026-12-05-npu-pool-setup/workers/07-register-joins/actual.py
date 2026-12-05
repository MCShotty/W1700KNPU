"""Role 07: qualify the supplied W28 cold and standalone register receipts.

Read-only. The raw capture, BOOT projection, CODE and LEAF are different
inputs. No adapters to the baseline's richer synthetic stack-slot schema.
"""

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
from struct import Struct, pack

import joins as j
from rv32_slice import (Code, Store, add_immediate, direct_jump, is_ret,
                         sp_load, store_op, straight_line)


SIDES = ('parent', 'child')
CUTS = ('before', 'after')
COLD = tuple(name for name in j.JOINS if name != 'stand')
COUNTS = dict(zip(COLD, (8, 1, 2, 1, 3)))
POINTER_TAGS = {'small_ptr': '8a', 'regular_ptr': '12', 'finish': '1d'}
GETTERS = ((0x84004ec8, 0x8a), (0x84004eec, 0x12), (0x84004f2a, 0x1d))
COLD_ENTRY, COLD_RET = 0x84004e76, 0x84004f48
CODE_BASE, LEAF_BYTES = 0x84000000, 66
_ELF_HEADER = Struct('<16sHHIIIIIHHHHHH')
_SECTION_HEADER = Struct('<10I')
need = j._need


@dataclass(frozen=True)
class Inputs:
    capture: bytes
    boot: dict
    leaf: dict
    build: dict
    parent_code: bytes
    child_code: bytes
    leaf_elf: bytes
    reference_elf: bytes


def _path(variable):
    value = os.environ.get(variable)
    need(bool(value), f'missing actual input: {variable}')
    return Path(value)


def _read(path):
    need(path.is_file(), f'{path.name}: expected an actual regular file')
    return path.read_bytes()


def _json(raw, label):
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=j._unique)
    except (ValueError, RecursionError) as exc:
        raise j.ContractError(f'{label}: invalid JSON ({type(exc).__name__})') from None


def _load():
    here = _path('W28_HERE')
    return Inputs(_read(_path('W28_REGISTERS')), _json(_read(here / 'BOOT.json'), 'BOOT'),
                  _json(_read(here / 'LEAF.json'), 'LEAF'),
                  _json(_read(here / 'PAIR.json'), 'PAIR')['build'],
                  _read(_path('W28_PARENT_CODE')), _read(_path('W28_CHILD_CODE')),
                  _read(_path('W28_LEAF_ELF')), _read(_path('W28_REFERENCE_ELF')))


def _digest(raw):
    return sha256(raw).hexdigest()


def _leaf_section(raw, label, *, stock):
    """Extract the complete on-disk leaf section without using ELF symbols."""
    need(len(raw) >= _ELF_HEADER.size and raw[:7] == b'\x7fELF\x01\x01\x01',
         f'{label}: expected a little-endian ELF32 file')
    (_, _, machine, version, _, _, shoff, _, ehsize, _, _,
     shentsize, shnum, shstrndx) = _ELF_HEADER.unpack_from(raw)
    need(machine == 243 and version == 1 and ehsize == _ELF_HEADER.size,
         f'{label}: invalid RV32 ELF header')
    need(shentsize == _SECTION_HEADER.size and shnum > 1 and
         ehsize <= shoff <= len(raw) - shnum * shentsize,
         f'{label}: invalid ELF section table')

    def section(index):
        return _SECTION_HEADER.unpack_from(raw, shoff + index * shentsize)

    sections = (section(index) for index in range(1, shnum))
    if stock:
        need(0 < shstrndx < shnum, f'{label}: missing ELF section names')
        _, kind, _, _, offset, size, *_ = section(shstrndx)
        need(kind == 3 and ehsize <= offset <= len(raw) - size,
             f'{label}: invalid ELF section-name table')
        names = raw[offset:offset + size]
        leaves = [s for s in sections if names.startswith(b'.setup_leaf\0', s[0])]
        what = '.setup_leaf'
    else:
        # The separately assembled ELF contains only one nonempty code section.
        leaves = [s for s in sections if s[1] == 1 and s[2] & 4 and s[5] != 0]
        what = 'executable leaf'
    need(len(leaves) == 1, f'{label}: expected one {what} section')
    _, kind, _, _, offset, size, *_ = leaves[0]
    need(kind == 1 and size == LEAF_BYTES and ehsize <= offset <= len(raw) - size,
         f'{label}: expected a file-backed {LEAF_BYTES}-byte {what} section')
    return raw[offset:offset + size]


def _check_leaf_references(ev):
    offset = j.JOINS['stand'][0] - CODE_BASE
    stop = offset + LEAF_BYTES
    need(0 <= offset and stop <= len(ev.parent_code), 'parent CODE: truncated standalone leaf')
    original = ev.parent_code[offset:stop]
    for label, raw, stock in (('W28_LEAF_ELF', ev.leaf_elf, False),
                              ('W28_REFERENCE_ELF', ev.reference_elf, True)):
        need(_leaf_section(raw, label, stock=stock) == original,
             f'{label}: leaf section differs from parent CODE')


def _projection(gpr):
    return {'gpr': _digest(pack('<32I', *gpr)), 'sp': gpr[j.SP], 'ra': gpr[j.RA]}


def _capture(raw, boot):
    digest = _digest(raw)
    need(digest == boot.get('register_capture'), 'W28_REGISTERS: raw SHA256 differs from BOOT')
    doc = _json(raw, 'W28_REGISTERS')
    j._fields(doc, set(SIDES), 'W28_REGISTERS sides')
    j._fields(boot['phases'], set(SIDES), 'BOOT phase sides')
    samples = {}
    for side in SIDES:
        stages = boot['phases'][side]['stages']
        j._fields(stages, set(COLD), f'BOOT {side} stages')
        j._fields(doc[side], set(COLD), f'W28_REGISTERS {side} phases')
        samples[side] = {}
        for phase in COLD:
            j._fields(doc[side][phase], set(CUTS), f'W28_REGISTERS {side}.{phase}')
            j._fields(stages[phase], set(CUTS), f'BOOT {side}.{phase}')
            samples[side][phase] = {}
            for cut in CUTS:
                label = f'{side}.{phase}.{cut}'
                r = j._gprs(doc[side][phase][cut], label)
                row = stages[phase][cut]
                j._fields(row, {'gpr', 'sp', 'ra'}, f'BOOT {label}')
                need(j._word(row['sp']) and j._word(row['ra']) and _projection(r) == row,
                     f'{label}: BOOT GPR/SP/RA projection mismatch')
                samples[side][phase][cut] = r
    return digest, samples


def _match(label, want, got, lanes=range(32)):
    wrong = [f'x{i}/{j.REGS[i]}' for i in lanes if want[i] != got[i]]
    need(not wrong, f'{label}: mismatched lanes ' + ', '.join(wrong))


def _pair(value, want, label):
    need(type(value) is list and all(j._word(word) for word in value) and value == list(want),
         f'{label}: wrong address/value record')


def _symbol(build, name):
    row = build['symbols'][name]
    pc, size = row['pc'], row['bytes']
    need(j._word(pc) and pc % 2 == 0 and type(size) is int and 0 < size <= 4096
         and size % 2 == 0 and pc + size <= j.MASK + 1, f'PAIR {name}: bad symbol extent')
    return pc, pc + size


def _jump(code, at, rd, target, label):
    insn = code.insn(at)
    want = rd, target, at + insn.size
    need(direct_jump(insn) == want, f'{label}: wrong JAL/C.J target or link register')
    return want[2]


def _layout(code, build, name):
    """Find the real source call and the separate no-link rejoin in CODE."""
    site, join = j.JOINS[name]
    path = build['paths'][name]
    need((path['site'], path['join']) == (site, join), f'{name}: PAIR cut map mismatch')
    route, end = _symbol(build, f'w28_{name}_route')
    callee = path['callee']
    entry, limit = _symbol(build, callee)
    _jump(code, site, 0, route, f'{name} route entry')
    instructions = tuple(code.walk(route, end))
    jumps = [(i.pc, direct_jump(i)) for i in instructions]
    calls = [(pc, d[2]) for pc, d in jumps if d and d[:2] == (j.RA, entry)]
    exits = [pc for pc, d in jumps if d and d[:2] == (0, join)]
    need(len(calls) == len(exits) == 1 and calls[0][1] <= exits[0],
         f'{name}: no unique source call and native rejoin')
    pc, link = calls[0]
    need(link != join, f'{name}: internal link confused with native join')
    helper = tuple(code.walk(entry, limit))
    need(is_ret(helper[-1]), f'{name}: C helper has no terminal ret')
    stores = tuple(i for i in helper if store_op(i) is not None)
    return {'symbol': callee[4:], 'site': pc, 'entry': entry, 'return_link': link,
            'rejoin_site': exits[0], 'native_join': join}, stores


def _cold_stores(rows, offset, phase, effect, instructions, before, side):
    label = f'BOOT {side}.{phase} stores'
    need(len(effect) == len(instructions) == COUNTS[phase], f'{label}: wrong store count in CODE')
    for n, (store, insn) in enumerate(zip(effect, instructions)):
        row = rows[offset + n]
        j._fields(row, {'phase', 'cell', 'width', 'pc', 'value', 'instruction'}, label)
        op = store_op(insn)
        need(all(j._word(row[k]) for k in ('cell', 'width', 'pc', 'instruction')) and
             (row['phase'], row['cell'], row['width'], row['pc'], row['instruction']) ==
             (phase, store.cell, store.op.width, insn.pc, insn.word) and op.width == row['width'],
             f'{label}: order/address/width/encoding mismatch at store {n}')
        tag = POINTER_TAGS.get(phase) if n == 0 else None
        value = row['value']
        if tag is not None:
            # BOOT measured equality to a getter result, not a literal address.
            need(value == tag and store.value == before[j.A0], f'{label}: getter publication mismatch')
        else:
            need(j._word(value) and value == store.value, f'{label}: wrong numeric store value')


def _stack_links(code, side, init, samples):
    """Use measured endpoints/getter entries; inspect spills, don't supply slot contents."""
    caller = samples['boot']['before']
    sp, ra = caller[j.SP], caller[j.RA]
    need(sp >= 16 and ra % 2 == 0, f'{side}: invalid native SP/RA at boot site')
    frame_sp = sp - 16
    need(add_immediate(code.insn(COLD_ENTRY)) == (j.A5, 0, 28),
         f'{side}: wrong instruction preceding the boot site')
    public = init['public']
    need(type(public) is list and len(public) == 2 and
         all(type(row) is list and len(row) == 4 for row in public) and
         public[0][0] == 'entry' and public[0][2:] == [COLD_ENTRY, ra] and
         public[1][0] == 'returned' and public[1][2] == ra,
         f'{side}: BOOT public caller/return link mismatch')
    need(init['pointer_publications_match'] is True, f'{side}: BOOT did not confirm pointer publications')

    getter_calls = []
    for at, arg in GETTERS:
        link = _jump(code, at, j.RA, j.GETTER, f'{side} getter 0x{arg:x}')
        getter_calls.append({'site': at, 'target': j.GETTER, 'return_link': link, 'argument': arg})
    rows = init['getters']
    need(type(rows) is list and len(rows) == len(getter_calls), f'{side}: wrong getter count')
    for call, row in zip(getter_calls, rows):
        _pair(row, (call['argument'], call['return_link'], frame_sp), f'{side} getter link/SP')
    small_link, regular_link, last_link = [call['return_link'] for call in getter_calls]
    ras = dict(zip(COLD, (ra, small_link, small_link, regular_link, ra)))
    for phase in COLD:
        for cut in CUTS:
            r = samples[phase][cut]
            label = f'{side}.{phase}.{cut}'
            need(r[j.SP] == (sp if (phase, cut) == ('boot', 'before') else frame_sp),
                 f'{label}: wrong measured SP for native frame')
            need(r[j.RA] == ras[phase], f'{label}: wrong measured original RA')
            _match(f'{label} saved GPRs', caller, r, (i for i in j.ABI_HELD if i != j.SP))
    need(samples['boot']['after'][j.A0] == 0x8a and samples['small_clear']['after'][j.A0] == 0x12,
         f'{side}: wrong first or second getter argument at join')

    boot_join = j.JOINS['boot'][1]
    need(store_op(code.insn(boot_join)) == Store(4, j.SP, j.S0, 8),
         f'{side}: expected s0 spill at boot join, not inside boot slice')
    finish_site, finish_join = j.JOINS['finish']
    reloads = [sp_load(insn) for insn in code.walk(last_link, finish_site - 4)]
    need(len(reloads) == 2 and (j.RA, 12) in reloads and (j.S0, 8) in reloads,
         f'{side}: finish must follow the two native frame reloads')
    epilogue, stores, _ = straight_line(code, finish_join, COLD_RET, samples['finish']['after'])
    need(not stores and is_ret(code.insn(COLD_RET)) and not j.pre_ret_abi_diffs('cold', caller, epilogue),
         f'{side}: wrong native epilogue SP/ABI/return effect')
    return {'caller_sp': sp, 'frame_sp': frame_sp, 'public_return_link': ra,
             'getter_calls': getter_calls, 'epilogue_sp_restoration': 'static ISA prediction'}


def _cold(boot, captures, parent, child, build):
    routes = {name: _layout(child, build, name) for name in COLD}
    report = {name: {'native_pcs': list(j.JOINS[name]), 'gprs_checked_per_side': 32,
                     'stores_per_side': COUNTS[name], 'changed_gprs': {}} for name in COLD}
    stacks = {}
    for side, code in zip(SIDES, (parent, child)):
        observed = boot['phases'][side]
        need(type(observed['standalone']) is int and observed['standalone'] == 0,
             f'BOOT {side}: standalone not expected in cold capture')
        want_calls = [[name, link['symbol'], link['entry'], link['return_link']]
                      for name, (link, _) in routes.items()] if side == 'child' else []
        need(observed['calls'] == want_calls, f'BOOT {side}: C call entry/order/true return link mismatch')
        rows = observed['stores']
        need(type(rows) is list and len(rows) == sum(COUNTS.values()), f'BOOT {side}: wrong store count')
        samples, offset = captures[side], 0
        for name in COLD:
            label = f'{side}.{name}'
            before, after = (samples[name][cut] for cut in CUTS)
            fixed = j._SITE_FIXED.get(name, {})
            need(all(before[i] == value for i, value in fixed.items()), f'{label}: native site prerequisites')
            expected, effects, writes = straight_line(parent, *j.JOINS[name], before)
            _match(f'{label}.after native ISA', expected, after)
            spills = tuple(e for e in effects if e.op.base == j.SP)
            data = tuple(e for e in effects if e.op.base != j.SP)
            if name == 'boot':
                need(len(spills) == 1 and spills[0].op == Store(4, j.SP, j.RA, 12) and
                     (spills[0].cell, spills[0].value) == (after[j.SP] + 12, before[j.RA]),
                     f'{label}: wrong native RA spill effect')
            else:
                need(not spills, f'{label}: unexpected native stack store')
            instructions = tuple(e.insn for e in data) if side == 'parent' else routes[name][1]
            _cold_stores(rows, offset, name, data, instructions, before, side)
            offset += len(data)
            report[name]['written_gprs'] = [j.REGS[i] for i in writes]
            report[name]['changed_gprs'][side] = [j.REGS[i] for i in range(32) if before[i] != after[i]]
        stacks[side] = _stack_links(code, side, boot['cohorts'][side]['initializer'], samples)
    for name in COLD:
        for cut in CUTS:
            _match(f'paired {name}.{cut}', captures['parent'][name][cut], captures['child'][name][cut])
    return {'joins': report, 'all_lanes_paired': True, 'native_frame_bytes': 16,
            'stack_and_links': stacks, 'intermediate_slot_contents': 'not observed',
            'child_c_calls': {name: route[0] for name, route in routes.items()}}


def _stand(leaf, parent, child, build):
    site, join = j.JOINS['stand']
    need(leaf['standalone'] == site, 'LEAF: wrong public standalone entry')
    for code in (parent, child):
        need(is_ret(code.insn(join)), 'LEAF: public join is not a native ret')
    link, helper_stores = _layout(child, build, 'stand')
    need(len(helper_stores) == 8, 'LEAF: wrong C descriptor store count')
    cases = leaf['cases']
    need(type(cases) is dict and len(cases) == 4, 'LEAF: expected four full fixtures')
    returns = dict.fromkeys(SIDES, 0)
    depths = {'parent': 0, 'child': 64}  # Measured peak depths, checked in every full fixture.
    written = []
    for key, case in cases.items():
        parts = key.split(':')
        need(len(parts) == 3 and parts[-1] in ('1', '2'), 'LEAF: invalid fixture key')
        count = int(parts[-1])
        paired = {}
        for side in SIDES:
            label = f'LEAF {key} {side}'
            row = case[side]
            need(row['halt'] is None and type(row['stack_depth']) is int and row['stack_depth'] == depths[side],
                 f'{label}: wrong measured stack depth or unexpected cutpoint')
            for field in ('entries', 'joins', 'returns'):
                need(type(row[field]) is list and len(row[field]) == count, f'{label}: wrong {field} count')
            need(type(row['events']) is list and len(row['events']) == 8 * count,
                 f'{label}: wrong store count')
            source = [] if side == 'parent' else [[link['entry'], link['return_link']]] * count
            need(row['source'] == source, f'{label}: wrong internal source entry/true link')
            paired[side] = []
            for i, (entry, at_join, returned) in enumerate(zip(row['entries'], row['joins'], row['returns'])):
                visit = f'{label} visit {i + 1}'
                before = j._gprs(entry, visit + ' entry')
                after = j._gprs(at_join, visit + ' join')
                out = j._gprs(returned['registers'], visit + ' public return')
                expected, effects, writes = straight_line(parent, site, join, before)
                native, _, native_stores = j.native_effect('stand', before)
                need(expected == native and tuple((e.cell, e.op.width, e.value) for e in effects) == native_stores,
                     f'{visit}: native decode disagrees with standalone baseline')
                _match(visit + ' join native ISA', expected, after)
                _match(visit + ' public return registers', after, out)
                public_link = returned['link']
                need(j._word(public_link) and public_link % 2 == 0 and
                     public_link == before[j.RA] and public_link != link['return_link'],
                     f'{visit}: wrong public return link (not the C source link)')
                need(before[j.SP] == after[j.SP] == out[j.SP] and not j.pre_ret_abi_diffs('stand', before, after),
                     f'{visit}: wrong public stack/ABI')
                need(type(returned['stores']) is int and returned['stores'] == 8 * (i + 1),
                     f'{visit}: wrong cumulative store count')
                for n, e in enumerate(effects):
                    insn = e.insn if side == 'parent' else helper_stores[n]
                    need(store_op(insn).width == e.op.width, f'{visit}: wrong CODE store width')
                    _pair(row['events'][i * 8 + n], (insn.pc, e.cell, e.op.width, e.value), visit + ' store')
                written = [j.REGS[k] for k in writes]
                paired[side].append((before, after, out))
                returns[side] += 1
        need(paired['parent'] == paired['child'], f'LEAF {key}: paired public GPR vectors differ')
    need(returns == dict.fromkeys(SIDES, 6), 'LEAF: expected six observed public returns per side')
    return {'native_pcs': [site, join], 'fixtures': len(cases), 'public_returns': returns,
            'gprs_checked_per_join': 32, 'written_gprs': written, 'measured_peak_stack_bytes': depths,
            'child_c_call': link, 'cold_standalone_visits': 0}


def _verify(ev):
    digest, samples = _capture(ev.capture, ev.boot)
    need(ev.boot['physical'] is False and ev.boot['observer_writes'] is False,
         'BOOT: expected passive, nonphysical observations')
    need(_digest(ev.parent_code) == ev.build['parent_code'], 'parent CODE SHA256 differs from PAIR')
    need(_digest(ev.child_code) == ev.build['code'], 'child CODE SHA256 differs from PAIR')
    parent, child = Code.raw(ev.parent_code), Code.raw(ev.child_code)
    _check_leaf_references(ev)
    return {'schema': 'w28-register-joins/v1', 'physical': False,
            'register_capture_sha256': digest, 'boot_projections_checked': len(SIDES) * len(COLD) * len(CUTS),
            'strict_gpr_joins': list(j.JOINS), 'cold': _cold(ev.boot, samples, parent, child, ev.build),
            'standalone': _stand(ev.leaf, parent, child, ev.build)}


def check():
    """Verify the actual local inputs and return a small JSON-serializable report."""
    return _verify(_load())
