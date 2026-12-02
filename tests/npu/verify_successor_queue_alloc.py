#!/usr/bin/env python3
"""Run the linked mt76 queue allocator through its allocation/error boundary."""
import argparse
from dataclasses import dataclass
from errno import EBUSY, ENODEV, ENOMEM, EPROTO, ESHUTDOWN
from io import BytesIO
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_RELOC_TYPE_AARCH64
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import arm64_const as arm

from test_rxwi_retirement_native import CORE, Module, REGS
import npu_successor_sources as sources
from npu_replay_proof import path_under, require

ALLOC = 'mt76_dma_alloc_queue'
OWNER = 'mt76_npu_alloc_queue_mem'
CALLER = 'mt76_npu_rx_queue_init'
PROVIDER = 'airoha_npu_wlan_alloc_queue_mem'
DEV, QUEUE, STACK, END = 0x40000000, 0x41000000, 0x42000000, 0x1f000000
NPU, CLIENT, DMA_DEV = 0x51000000, 0x52000000, 0x53000000
DESC, ENTRY, DMA = 0x60000000, 0x61000000, 0x90000000
N = 32


@dataclass(frozen=True)
class Case:
    name: str
    flags: int = 0
    width: int = 16
    error: int | None = None  # None ends at page-pool entry, not a full queue setup.
    reply: int = 0
    held: bool = True
    attached: bool = True
    closing: bool = False
    managed: bool = False
    event_queue: bool = False
    borrowed_event: bool = False
    busy: str = ''
    fail_allocation: str = ''
    count: int = N


CASES = (
    Case('ordinary-descriptor'), Case('wed-indication', 0x74, 8),
    Case('npu-tx', 0x200, 208), Case('npu-rx', 0x208, 24),
    Case('txfree-event', 4, event_queue=True, borrowed_event=True),
    Case('txfree-other-queue', 4), Case('event-queue-wrong-flags', event_queue=True),
    Case('checked-closing', closing=True, error=-ESHUTDOWN),
    Case('held-provider-missing', attached=False, error=-ENODEV),
    Case('held-managed-refused', reply=1, error=-EPROTO),
    Case('unexpected-positive-refused', reply=2, error=-EPROTO),
    Case('provider-exhausted', reply=-ENOMEM, error=-ENOMEM),
    Case('legacy-provider-managed', 0x208, 24, held=False, managed=True, reply=1),
    Case('non-npu-managed', held=False, attached=False, managed=True),
    Case('managed-no-descriptors', held=False, attached=False, managed=True, fail_allocation='desc', error=-ENOMEM),
    Case('managed-no-entries', held=False, attached=False, managed=True, fail_allocation='entry', error=-ENOMEM),
    Case('already-has-descriptors', busy='desc', error=-EBUSY),
    Case('already-has-entries', busy='entry', error=-EBUSY),
)


def caller_prefix(module):
    """Only the prefix ending at the RX caller's first external call is needed."""
    elf = ELFFile(BytesIO(module.raw))
    sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(CALLER)
    section = sym['st_shndx']
    start, length = sym['st_value'], sym['st_size']
    require(elf.get_section(section).name == '.text' and length > 0, 'Wrong RX caller section')
    relocs = []
    for group in elf.iter_sections():
        if group['sh_type'] == 'SHT_RELA' and group['sh_info'] == section:
            symbols = elf.get_section(group['sh_link'])
            relocs.extend((r['r_offset'], r['r_info_type'], symbols.get_symbol(r['r_info_sym']).name)
                          for r in group.iter_relocations() if start <= r['r_offset'] < start + length)
    offset, kind, target = min(relocs)
    require(kind == ENUM_RELOC_TYPE_AARCH64['R_AARCH64_CALL26'] and target == 'mutex_lock'
            and 0 < offset - start <= 128, 'RX caller does not first acquire its device mutex')
    return CORE + start, CORE + offset


def cpu_for(module):
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.mem_map(CORE, 0x100000, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_write(CORE, bytes(module.text))
    for base, length in ((DEV, 0x10000), (QUEUE, 0x1000), (STACK, 0x10000), (END, 0x1000)):
        cpu.mem_map(base, length)
    cpu.reg_write(arm.UC_ARM64_REG_SP, STACK + 0xf000)
    cpu.reg_write(REGS[30], END)
    return cpu


def device_mutex(module):
    cpu = cpu_for(module)
    start, lock_call = caller_prefix(module)
    cpu.reg_write(REGS[0], DEV)
    cpu.reg_write(REGS[1], DEV + 0x33f8 + 19 * 0x80)
    cpu.emu_start(start, lock_call, timeout=100000, count=64)
    require(cpu.reg_read(arm.UC_ARM64_REG_PC) == lock_call, 'RX caller did not reach its mutex')
    mutex = cpu.reg_read(REGS[0])
    require(DEV <= mutex < DEV + 0x10000, 'RX caller lock is not in the modeled device')
    return mutex


def exercise(module, dev_lock, case, *, provider=None):
    cpu = cpu_for(module)
    q = DEV + 0x3af8 if case.event_queue else QUEUE
    n = case.count
    backing = (DESC, DMA, ENTRY) if provider is None else provider.prepare(cpu)

    def write(addr, width, number):
        cpu.mem_write(addr, number.to_bytes(width, 'little'))

    def read(addr, width):
        return int.from_bytes(cpu.mem_read(addr, width), 'little')

    # Offsets belong to the matched successor module, not a portable kernel ABI.
    for offset, value in ((2160, CLIENT), (2168, DMA_DEV), (26816, NPU if case.attached else 0)):
        write(DEV + offset, 8, value)
    write(DEV + 0x4000 + 9964, 4, 0x79900000)
    write(DEV + 0x6000 + 2660, 1, case.held)
    write(DEV + 0x6000 + 2661, 1, case.closing)
    write(q + 0x40, 2, case.flags)
    write(q + 0x30, 4, 7)
    if case.busy:
        write(q + (0x20 if case.busy == 'desc' else 0x10), 8, DESC if case.busy == 'desc' else ENTRY)
    for index, value in enumerate((DEV, q, 0, n, 2048, 0)):
        cpu.reg_write(REGS[index], value)
    locks, acquired, calls, widths = {dev_lock}, [], [], []
    provider_event = None
    at_pool = False

    def hook(_, pc, insn_bytes, __):
        nonlocal at_pool, provider_event
        if provider is not None and provider.module.contains(pc):
            return provider.step(cpu, pc, locks, dev_lock)
        require(insn_bytes == 4 and module.contains(pc), 'Execution left selected linked bodies')
        name = module.calls.get(pc)
        if name is None:
            word = struct.unpack_from('<I', module.text, pc - CORE)[0]
            require(word >> 26 != 0x25, 'Unexpected local BL before allocation boundary')
            return
        args = [cpu.reg_read(reg) for reg in REGS[:8]]
        result = 0
        calls.append(name)
        if name == OWNER:
            require(args[:3] == [DEV, q, case.width], 'Wrong compiled allocator argument or descriptor size')
            widths.append(args[2])
            cpu.reg_write(REGS[30], pc + 4)
            cpu.reg_write(arm.UC_ARM64_REG_PC, module.functions[OWNER][0])
            return
        if name == 'mutex_lock':
            require(args[0] == DEV + 0x6968 and args[0] not in locks, 'Recursive or wrong allocation mutex')
            locks.add(args[0])
            acquired.append(args[0])
        elif name == 'mutex_unlock':
            require(args[0] == DEV + 0x6968 and args[0] in locks, 'Wrong allocation mutex release')
            locks.remove(args[0])
        elif name == PROVIDER:
            require(locks == {dev_lock, DEV + 0x6968} and
                    args[:7] == [NPU, CLIENT, DMA_DEV, n, case.width, 40, int(case.borrowed_event)],
                    'Wrong provider owner, geometry or RX-event classification')
            provider_event = bool(args[6])
            require(STACK <= args[7] <= STACK + 0xffff - 24, 'Provider result is not the stack record')
            if provider is not None:
                provider.enter(cpu, pc)
                return
            if case.reply == 0:
                cpu.mem_write(args[7], struct.pack('<QQQ', DESC, DMA, ENTRY))
            result = case.reply
        elif name == 'dmam_alloc_attrs':
            require(case.managed and locks == {dev_lock} and
                    args[:3] == [DMA_DEV, n * case.width, q + 0x68], 'Unexpected managed descriptor allocation')
            if case.fail_allocation != 'desc':
                write(args[2], 8, backing[1])
                result = backing[0]
        elif name == 'devm_kmalloc':
            require(case.managed and locks == {dev_lock} and args[:2] == [CLIENT, n * 40],
                    'Wrong managed queue entry allocation')
            result = 0 if case.fail_allocation == 'entry' else backing[2]
        elif name == 'mt76_create_page_pool':
            require(args[:2] == [DEV, q] and locks == {dev_lock}, 'Unexpected page-pool boundary')
            at_pool = True
            cpu.emu_stop()
            return
        else:
            raise ValueError('Unexpected call before queue allocation completed: ' + str(name))
        for index, reg in enumerate(REGS[:19]):
            cpu.reg_write(reg, (result if index == 0 else 0xbad00000 + index) & ((1 << 64) - 1))
        cpu.reg_write(REGS[30], pc + 4)
        cpu.reg_write(arm.UC_ARM64_REG_PC, pc + 4)

    cpu.hook_add(UC_HOOK_CODE, hook)
    cpu.emu_start(module.functions[ALLOC][0], END, timeout=2000000 if provider else 200000,
                  count=16384 if provider else 512)
    require(locks == {dev_lock} and len(acquired) == int(not case.busy), 'Unbalanced lock or busy-path lookup')
    require(widths == ([] if case.busy else [case.width]), 'Wrong number of linked owner-helper entries')
    require(calls.count(PROVIDER) == int(not case.busy and case.attached and not case.closing),
            'Missing or unexpected provider call')
    require(calls.count('dmam_alloc_attrs') == int(case.managed) and
            calls.count('devm_kmalloc') == int(case.managed and case.fail_allocation != 'desc'),
            'Wrong number of managed allocations')
    count = read(q + 0x30, 4)
    if case.error is None:
        require(at_pool and count == n and (read(q + 0x20, 8), read(q + 0x68, 8), read(q + 0x10, 8)) ==
                backing, 'Allocation did not deliver the expected queue storage')
    else:
        returned = struct.unpack('<i', struct.pack('<I', cpu.reg_read(REGS[0]) & 0xffffffff))[0]
        require(not at_pool and cpu.reg_read(arm.UC_ARM64_REG_PC) == END and returned == case.error and
                count == (7 if case.busy else 0), 'Wrong allocation error or descriptor count')
        require(cpu.reg_read(arm.UC_ARM64_REG_SP) == STACK + 0xf000, 'Unbalanced stack on allocator return')
    if provider is not None:
        provider.observe(cpu, q)
    return dict(name=case.name, descriptor_bytes=widths[0] if widths else None, returned_errno=case.error,
                next_page_pool=at_pool, provider_calls=calls.count(PROVIDER), provider_borrowed_event=provider_event,
                managed_descriptor_calls=calls.count('dmam_alloc_attrs'), managed_entry_calls=calls.count('devm_kmalloc'),
                ndesc_after=count)


def bound_module(authority, checked, filename, base, functions):
    paths = [name for name in checked['artifacts'] if Path(name).name == filename]
    require(len(paths) == 1, f'Expected one linked {filename}')
    name = paths[0]
    return Module(path_under(authority, name), base, functions, checked['artifacts'][name])


def verify(authority, contract_pin, producer, producer_pin):
    contract, _, lock = sources.verify_authority(authority, contract_pin)
    checked = sources.verify_producer(authority, contract, contract_pin, producer, producer_pin)
    module = bound_module(authority, checked, 'mt76.ko', CORE, (ALLOC, OWNER))
    mutex = device_mutex(module)
    rows = [exercise(module, mutex, case) for case in CASES]
    # Each deliberately wrong expectation must fail at its own guard on the same binary.
    negative = {}
    for case, outer, reason in (
            (Case('wrong-tx-width', 0x200, 16), mutex, 'Wrong compiled allocator argument or descriptor size'),
            (Case('wrong-event-owner', 4, event_queue=True), mutex, 'Wrong provider owner, geometry or RX-event classification'),
            (Case('held-falls-back', managed=True, reply=1, error=-EPROTO), mutex, 'Wrong number of managed allocations'),
            (Case('aliased-mutex'), DEV + 0x6968, 'Recursive or wrong allocation mutex')):
        try:
            exercise(module, outer, case)
        except ValueError as error:
            require(str(error) == reason, f'Wrong rejection for {case.name}: {error}')
            negative[case.name] = reason
        else:
            raise ValueError(f'False expectation accepted: {case.name}')
    return dict(kernel=lock['kernel'], source_contract_sha256=contract_pin, producer_sha256=producer_pin,
                module_sha256=module.sha256, caller_device_mutex_offset=mutex - DEV, allocation_mutex_offset=0x6968,
                observed_descriptor_bytes=sorted({row['descriptor_bytes'] for row in rows if row['descriptor_bytes']}),
                cases=rows, rejected_expectations=negative, provider_and_kernel_allocations_modeled=True, full_queue_setup=False,
                physical_retirement=False, board_contact=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--authority', type=Path, required=True)
    parser.add_argument('--contract-sha256', required=True)
    parser.add_argument('--producer', type=Path, required=True)
    parser.add_argument('--producer-sha256', required=True)
    parser.add_argument('--check', type=Path)
    args = parser.parse_args()
    try:
        authority = path_under(sources.ROOT / '.local', sources.ROOT / args.authority, directory=True)
        report = verify(authority, args.contract_sha256, args.producer, args.producer_sha256)
        if args.check:
            require(report == json.loads(args.check.read_bytes()), 'Linked queue replay receipt differs')
        else:
            print(json.dumps(report, indent=2, sort_keys=True))
    except (AssertionError, OSError, KeyError, ValueError) as error:
        parser.exit(1, f'successor queue replay: {error}\n')


if __name__ == '__main__':
    main()
