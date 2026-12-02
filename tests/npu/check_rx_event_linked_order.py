"""Check the RX-event bind and allocation-error paths in two actual AArch64 modules."""
import argparse
from collections import defaultdict
from graphlib import TopologicalSorter
from io import BytesIO
import json
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, CS_GRP_JUMP, CS_GRP_RET
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_REG
from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_RELOC_TYPE_AARCH64

from npu_replay_proof import digest, require

OUTER = 'airoha_npu_wlan_alloc_queue_mem'
ALLOC = '__kvmalloc_node_noprof'


def inspect(path, pin, corrected):
    require(digest(path) == pin, 'Module SHA-256 differs')
    elf = ELFFile(BytesIO(path.read_bytes()))
    require(elf.little_endian and elf['e_machine'] == 'EM_AARCH64' and elf['e_type'] == 'ET_REL',
            'Expected a little-endian AArch64 module')
    syms = elf.get_section_by_name('.symtab')
    symbol, = syms.get_symbol_by_name(OUTER)
    sec, start, size = (symbol[n] for n in ('st_shndx', 'st_value', 'st_size'))
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    ins = {i.address: i for i in decoder.disasm(elf.get_section(sec).data()[start:start+size], start)}
    require(size > 0 and len(ins) * 4 == size, 'Incomplete function decoding')
    local = {s['st_value']: s.name for s in syms.iter_symbols()
             if s['st_shndx'] == sec and s['st_info']['type'] == 'STT_FUNC'}
    reloc = {}
    for group in elf.iter_sections():
        if group['sh_type'] == 'SHT_RELA' and group['sh_info'] == sec:
            table = elf.get_section(group['sh_link'])
            for r in group.iter_relocations():
                if r['r_offset'] in ins:
                    require(r['r_info_type'] == ENUM_RELOC_TYPE_AARCH64['R_AARCH64_CALL26'],
                            'Unexpected outer-function relocation')
                    reloc[r['r_offset']] = table.get_symbol(r['r_info_sym']).name
    graph, calls, returns = {}, defaultdict(list), set()
    for pc, i in ins.items():
        m = i.mnemonic
        if m == 'ret':
            returns.add(pc)
            edges = []
        elif m == 'bl':
            target = reloc.get(pc, local.get(i.operands[-1].imm))
            require(target, 'Unresolved direct call')
            calls[target].append(pc)
            edges = [pc + 4]
        elif m == 'b' or m.startswith('b.') or m in ('cbz', 'cbnz', 'tbz', 'tbnz'):
            require(i.operands[-1].type == ARM64_OP_IMM and pc not in reloc, 'Unknown branch target')
            edges = [i.operands[-1].imm] + ([] if m == 'b' else [pc + 4])
        else:
            require(not i.group(CS_GRP_JUMP) and not i.group(CS_GRP_RET) and m != 'blr',
                    'Unsupported indirect control flow')
            edges = [pc + 4]
        require(all(e in ins for e in edges), 'Control flow leaves the selected function')
        graph[pc] = edges

    def reachable(entry, blocked=()):
        seen, todo = set(), [entry]
        while todo:
            pc = todo.pop()
            if pc not in seen and pc not in blocked:
                seen.add(pc)
                todo.extend(graph[pc])
        return seen

    def return_branch(pc, branch, register):
        # Allow a copy or spill of the returned value, never a write to that register.
        pc += 4
        i = ins[pc]
        if i.mnemonic == 'str' and i.reg_name(i.operands[0].reg) == register:
            pc += 4
        elif i.mnemonic == 'mov' and all(op.type == ARM64_OP_REG for op in i.operands) and \
                i.reg_name(i.operands[1].reg) == register and i.reg_name(i.operands[0].reg) != register:
            pc += 4
        i = ins[pc]
        require(i.mnemonic == branch and i.reg_name(i.operands[0].reg) == register,
                'Missing checked branch on actual call result')
        return i.operands[-1].imm

    tuple(TopologicalSorter(graph).static_order())
    bind_name, = [n for n in ('airoha_npu_bind_rx_event_locked', 'airoha_npu_wlan_alloc_rx_event_session')
                  if n in calls]
    allocations = set(calls[ALLOC])
    bind, = calls[bind_name]
    require(returns and allocations and ({bind} | allocations | returns) <= reachable(start),
            'Unreachable required instruction')
    dominated = bind not in reachable(start, allocations)
    require(dominated == corrected, 'Wrong RX-event admission order')
    if corrected:
        alloc, = allocations
        lock, = calls['mutex_lock']
        unlock, = calls['mutex_unlock']
        free, = calls['kvfree']
        require(bind not in reachable(start, {lock}) and bind not in reachable(unlock+4),
                'Session lock does not cover entry allocation and bind')
        null_entry = return_branch(alloc, 'cbz', 'x0')
        zero = reachable(null_entry)
        require(returns & zero and unlock in zero and bind not in zero and free not in zero
                and not (returns & reachable(null_entry, {unlock}))
                and not (set(calls['dma_alloc_attrs']) & zero), 'Null-entry path can publish or free backing')
        failed = return_branch(bind, 'cbnz', 'w0')
        require(free in reachable(failed) and not (returns & reachable(failed, {free})),
                'Bind failure can return without dropping the private CPU entry')
    return dict(sha256=pin, symbol=OUTER, function_bytes=size, bind=bind_name, bind_offset=bind-start,
                entry_call_offsets=sorted(pc-start for pc in allocations), entry_dominates_bind=dominated,
                checked_null_entry_and_bind_failure=corrected)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('before', 'after'):
        parser.add_argument('--' + arg, required=True, type=Path)
        parser.add_argument('--' + arg + '-sha256', required=True)
    args = parser.parse_args()
    print(json.dumps(dict(before=inspect(args.before, args.before_sha256, False),
                          after=inspect(args.after, args.after_sha256, True), static_only=True), indent=2))
