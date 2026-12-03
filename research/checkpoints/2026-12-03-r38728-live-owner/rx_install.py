#!/usr/bin/env python3
"""Publish RX0 from the retained AArch64 modules, without running cold boot."""

import argparse
from collections import Counter
import ctypes
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import arm64_const as arm

ROOT = Path(__file__).resolve().parents[3]
MOUNT = ROOT / '.local/npu-build-scratch/native-c2'
SCRATCH = MOUNT / 'dec03-r38728-live-owner'
INPUTS = {
    ROOT / 'firmware/source-lock.json': '68910d19cf49666b4ad2fc9c56508c35d50fdd2ff168d67aa20202436c96b188',
    MOUNT / 'dec03-e5a5-tx3-audit/radio/mt76/mt76.ko': '810b7312d3cce8ea7c7f61067638a1ee1acf83f76c54c240b6d04cb0298790df',
    MOUNT / 'dec03-tx4-rro-close/kbuild-a/corrected/airoha_npu.ko': 'b25e74a7abd43348317c1356d74d49fc26919f8a718bbec226470bfc6da20e29',
}
CORE, PROVIDER, END = 0x10000000, 0x11000000, 0x1f000000
DEV, NPU, LIFE, STACK, OBJECTS = 0x40000000, 0x41000000, 0x42000000, 0x43000000, 0x44000000
ENDPOINT, DMA_DEV, BUS, DRV, NET, POOL, NAME, REGMAP = (OBJECTS + i * 4096 for i in range(8))
DESC, ENTRY, PAGE, PAGE_DMA = 0x48000000, 0x48100000, 0x50000000, 0x87000000
PAGE_META = ((PAGE + 0x8000000000) >> 12 << 6) - 0x140000000
N, STRIDE, QID, RX_BYTES = 512, 24, 19, 2120
Q, NAPI = DEV + 13416 + QID * 128, DEV + 0x960 + QID * 496
REG_BASE, RX0 = 0x1e900000, 0x30d180
SPTOP = STACK + 0x4000
A = [getattr(arm, f'UC_ARM64_REG_X{i}') for i in range(31)]
PC, SP = arm.UC_ARM64_REG_PC, arm.UC_ARM64_REG_SP
MASK64 = (1 << 64) - 1
RX_INIT, ALLOC = 'mt76_npu_rx_queue_init', 'airoha_npu_wlan_alloc_queue_mem'
GET_QUEUE = 'airoha_npu_wlan_queue_addr_get'
CORE_FUNCS = ('mt76_dma_attach', RX_INIT, 'mt76_dma_alloc_queue', 'mt76_npu_alloc_queue_mem',
              'mt76_create_page_pool', 'mt76_npu_queue_setup', 'mt76_dma_queue_reset',
              'mt76_dma_queue_magic_cnt_init.isra.0', 'mt76_dma_sync_idx', 'mt76_dma_read_dma_idx',
              'mt76_napi_add', 'mt76_npu_fill_rx_queue', 'mt76_napi_enable')


def need(condition, message):
    if not condition:
        raise ValueError(message)


def read(cpu, address, size=4):
    return int.from_bytes(cpu.mem_read(address, size), 'little')


def write(cpu, address, value, size=4):
    cpu.mem_write(address, value.to_bytes(size, 'little'))


def checked_inputs():
    blobs = []
    for path, pin in INPUTS.items():
        raw = path.read_bytes()
        need(hashlib.sha256(raw).hexdigest() == pin, f'Input pin mismatch: {path.name}')
        blobs.append(raw)
    return blobs[1:]


class Image:
    """Resolve the selected .ko paths in memory; do not build or patch an object."""

    def __init__(self, raw, base, names):
        self.base, self.calls = base, {}
        elf = ELFFile(BytesIO(raw))
        need(elf['e_machine'] == 'EM_AARCH64' and elf['e_type'] == 'ET_REL' and
             elf.elfclass == 64 and elf.little_endian, 'Unexpected module ABI')
        table = elf.get_section_by_name('.symtab')
        text = elf.get_section_index('.text')
        self.sections = {}
        for name, offset in (('.text', 0), ('.rodata', 0x40000), ('.rodata.str1.8', 0x80000)):
            section = elf.get_section_by_name(name)
            if section and section['sh_size']:
                need(section['sh_size'] <= 0x40000, 'Unexpected section size')
                self.sections[elf.get_section_index(name)] = (base + offset, bytearray(section.data()))
        syms = {s.name: s for s in table.iter_symbols() if s.name}
        self.symbols = {name: base + s['st_value'] for name, s in syms.items() if s['st_shndx'] == text}
        self.functions = {name: (self.symbols[name], syms[name]['st_size']) for name in names}
        ops = syms.get('mt76_dma_ops')
        self.ops = None
        for group in elf.iter_sections():
            index = group['sh_info']
            if group['sh_type'] != 'SHT_RELA' or index not in self.sections:
                continue
            address, data = self.sections[index]
            symbols = elf.get_section(group['sh_link'])
            for rel in group.iter_relocations():
                off, kind = rel['r_offset'], rel['r_info_type']
                pc = address + off
                callback = ops is not None and index == ops['st_shndx'] and off == ops['st_value'] + 8
                if not callback and (index != text or self.function(pc) is None):
                    continue
                sym = symbols.get_symbol(rel['r_info_sym'])
                if kind in (282, 283) and index == text:
                    word, = struct.unpack_from('<I', data, off)
                    need(word >> 26 == (0x25 if kind == 283 else 5) and not rel['r_addend'],
                         'Unexpected linked branch')
                    self.calls[pc] = (kind, sym.name, sym['st_shndx'] != 'SHN_UNDEF')
                    continue
                need(sym['st_shndx'] in self.sections, f'Unmodeled ELF target {sym.name} at {pc:#x}')
                target = self.sections[sym['st_shndx']][0] + sym['st_value'] + rel['r_addend']
                if callback:
                    need(kind == 257 and target == self.symbols['mt76_dma_alloc_queue'], 'Wrong DMA alloc op')
                    struct.pack_into('<Q', data, off, target)
                    self.ops = pc - 8
                    continue
                word, = struct.unpack_from('<I', data, off)
                if kind == 275 and word & 0x9f000000 == 0x90000000:  # ADRP
                    pages = ((target >> 12) - (pc >> 12)) & 0x1fffff
                    word = (word & ~0x60ffffe0) | ((pages & 3) << 29) | ((pages >> 2) << 5)
                elif kind == 277 and word & 0x7fc00000 == 0x11000000:  # ADD lo12
                    word = (word & ~0x003ffc00) | ((target & 4095) << 10)
                else:
                    raise ValueError(f'Unmodeled relocation {kind} at .text+{off:#x}')
                struct.pack_into('<I', data, off, word)

    def function(self, pc):
        return next((name for name, (start, size) in self.functions.items() if start <= pc < start + size), None)

    def install(self, cpu):
        for address, data in self.sections.values():
            perms = UC_PROT_READ | (UC_PROT_EXEC if address == self.base else 0)
            cpu.mem_map(address, (len(data) + 4095) & ~4095, perms)
            cpu.mem_write(address, bytes(data))


class BaseMismatch(ValueError):
    def __init__(self, event, expected):
        super().__init__('Native desc_base does not name the coherent allocation')
        self.event, self.expected = event, expected


class Witness:
    def __init__(self, core, provider, bus_address, forged=False):
        self.core, self.provider, self.bus_address, self.forged = core, provider, bus_address, forged
        self.cpu = cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        for image in (core, provider):
            image.install(cpu)
        for address, size in ((DEV, 0x10000), (NPU, 4096), (LIFE, 4096), (STACK, 0x4000),
                              (OBJECTS, 0x8000), (REG_BASE + 0x30d000, 4096)):
            cpu.mem_map(address, size, UC_PROT_READ | UC_PROT_WRITE)
        # Matched object fields. The checked endpoint is an input to this witness, not a boot result.
        fields = ((DEV + 2240, BUS, 8), (DEV + 2248, DRV, 8), (DRV, 0x100, 4),
                  (DEV + 2272, ENDPOINT, 8), (DEV + 2280, DMA_DEV, 8), (DEV + 2376, NET, 8),
                  (DEV + 10076, 0x79900000, 4), (DEV + 26736, 0x4f000000, 8),
                  (DEV + 26824, NPU, 8), (DEV + 27244, 1, 1),
                  (NPU, DMA_DEV, 8), (NPU + 8, REGMAP, 8), (NPU + 528, 70, 4), (NPU + 532, 71, 4),
                  (NPU + 712, provider.symbols[GET_QUEUE], 8), (NPU + 784, LIFE, 8),
                  (NPU + 1242, 1, 1), (NPU + 1248, 1, 8), (LIFE, DMA_DEV, 8),
                  (LIFE + 2256, ENDPOINT, 8), (LIFE + 2264, 1, 8),
                  (LIFE + 2292, 1, 1), (LIFE + 2309, 1, 1))
        for address, value, size in fields:
            write(cpu, address, value, size)
        for offset in (752, 760, 768, 776):
            write(cpu, NPU + offset, 0x4f001000 + offset, 8)  # Unmapped capability sentinels.
        self.native, self.locks, self.trace, self.posts = {}, [], [], []
        self.calls, self.regs = Counter(), []
        self.backing, self.fragments, self.allocation = [], 0, None
        cpu.hook_add(UC_HOOK_CODE, self.step)
        cpu.hook_add(UC_HOOK_MEM_WRITE, self.store, begin=DESC, end=DESC + N * STRIDE - 1)

    @staticmethod
    def site(image, pc):
        return dict(pc=hex(pc), text_offset=hex(pc - image.base), function=image.function(pc))

    def alias(self, cpu_address, dma_address, size):
        data = ctypes.create_string_buffer(size)
        self.backing.append(data)
        for address in (cpu_address, dma_address):
            self.cpu.mem_map_ptr(address, size, UC_PROT_READ | UC_PROT_WRITE, ctypes.addressof(data))

    def step(self, cpu, pc, size, _):
        image = self.provider if PROVIDER <= pc < PROVIDER + 0x40000 else self.core
        name = image.function(pc)
        need(size == 4 and name is not None, f'Unmodeled PC {pc:#x}')
        if pc == image.symbols[name]:
            self.native[name] = self.site(image, pc)
            if name == ALLOC:
                args = [cpu.reg_read(reg) for reg in A[:8]]
                need(args[:7] == [NPU, ENDPOINT, DMA_DEV, N, STRIDE, 40, 0] and self.locks ==
                     [DEV + 0x898, DEV + 0x6970], 'Wrong checked provider owner, locks or RX0 geometry')
            elif name == GET_QUEUE:
                need([cpu.reg_read(reg) for reg in A[:3]] == [NPU, 0, 0], 'Not the provider RX0 getter')
        if pc not in image.calls:
            return
        kind, target, local = image.calls[pc]
        if kind == 283:
            cpu.reg_write(A[30], pc + 4)
        if local or target == ALLOC:
            dest = image if local else self.provider
            need(target in dest.functions, 'Unexpected native callee: ' + target)
            cpu.reg_write(PC, dest.symbols[target])
        else:
            args = [cpu.reg_read(reg) for reg in A[:7]]
            self.calls[target] += 1
            result = self.service(target, args, self.site(image, pc))
            for index, reg in enumerate(A[:19]):
                cpu.reg_write(reg, (result if index == 0 else 0xbad00000 + index) & MASK64)
            cpu.reg_write(PC, cpu.reg_read(A[30]))

    def service(self, name, a, site):
        cpu = self.cpu
        if name == 'mutex_lock':
            need(a[0] in (DEV + 0x898, DEV + 0x6970, NPU + 1264, DEV + 0x6938, NET + 0x970)
                 and a[0] not in self.locks, 'Unexpected lock')
            self.locks.append(a[0])
        elif name == 'mutex_unlock':
            need(self.locks and self.locks.pop() == a[0], 'Unbalanced lock')
        elif name == '__kvmalloc_node_noprof':
            need(site['function'] == ALLOC and a[0] == N * 40 and self.calls[name] == 1, 'Wrong entry allocation')
            cpu.mem_map(ENTRY, (a[0] + 4095) & ~4095)
            return ENTRY
        elif name == 'dma_alloc_attrs':
            need(site['function'] == ALLOC and a[:2] == [DMA_DEV, N * STRIDE] and a[4] == 0
                 and STACK <= a[2] <= SPTOP - 8 and self.calls[name] == 1 and not self.regs,
                 'Wrong coherent allocation')
            self.alias(DESC, self.bus_address, a[1])
            self.allocation = dict(**site, cpu=hex(DESC), dma=hex(self.bus_address), bytes=a[1])
            self.trace.append('coherent-allocation')
            write(cpu, a[2], self.bus_address + (4096 if self.forged else 0), 8)
            return DESC
        elif name == 'memset':
            need(STACK <= a[0] and a[0] + a[2] <= SPTOP and a[1:3] == [0, 80], 'Unexpected memset')
            cpu.mem_write(a[0], bytes(a[2]))
            return a[0]
        elif name == 'page_pool_create':
            p = a[0]
            need(STACK <= p <= SPTOP - 80 and read(cpu, p + 4) == 256 and read(cpu, p + 16, 8) == DMA_DEV
                 and read(cpu, p + 24, 8) == NAPI and read(cpu, p + 32) == 2 and read(cpu, p + 36) == 4096,
                 'Wrong native RX0 page-pool parameters')
            self.alias(PAGE, PAGE_DMA, N * 4096)
            cpu.mem_map(PAGE_META, N * 64)
            self.trace.append('page-pool-create')
            return POOL
        elif name == 'regmap_write':
            index = len(self.regs)
            order = ((RX0 + 8, 0), (RX0 + 12, 0), (RX0 + 4, N), (RX0, self.bus_address))
            need(a[0] == REGMAP and index < len(order) and a[1] == order[index][0] and self.allocation,
                 'Wrong RX0 register or publication order')
            event = dict(**site, regmap_offset=hex(a[1]), guest_mmio=hex(REG_BASE + a[1]), value=hex(a[2]))
            if a[1] == RX0:
                need(site['function'] == 'mt76_dma_sync_idx' and read(cpu, REG_BASE + RX0) == 0,
                     'Base was preinstalled or did not come from native sync')
                if a[2] != self.bus_address or read(cpu, Q + 104, 8) != self.bus_address:
                    raise BaseMismatch(event, self.bus_address)
                need(read(cpu, Q + 32, 8) == DESC and read(cpu, Q + 16, 8) == ENTRY and
                     read(cpu, LIFE + 2248) == 1 and cpu.mem_read(LIFE + 320, 40) ==
                     struct.pack('<5Q', DESC, self.bus_address, ENTRY, N * STRIDE, N * 40),
                     'Queue does not match the provider retention record')
                self.trace.append('base-installed')
            need(a[2] == order[index][1], 'Wrong native queue geometry value')
            self.regs.append(event)
            write(cpu, REG_BASE + a[1], a[2])
        elif name == 'regmap_read':
            need(a[:2] == [REGMAP, RX0 + 12] and len(self.regs) == 4 and self.calls[name] == 1
                 and STACK <= a[2] <= SPTOP - 4, 'Unexpected DMA-index read')
            write(cpu, a[2], read(cpu, REG_BASE + a[1]))
        elif name == 'devm_kasprintf':
            need(a[:2] == [ENDPOINT, 0xcc0] and a[3] == 0 and
                 cpu.mem_read(a[2], 12) == b'mt76-npu.%d\0', 'Wrong native queue name')
            cpu.mem_write(NAME, b'mt76-npu.0\0')
            return NAME
        elif name == 'netif_napi_add_weight_locked':
            need(a[:4] == [NET, NAPI, self.core.symbols['mt76_npu_rx_poll'], 64]
                 and self.locks[-1] == NET + 0x970, 'Wrong NAPI poll binding')
        elif name == 'devm_request_threaded_irq':
            need(a == [ENDPOINT, 70, self.core.symbols['mt76_npu_irq_handler'], 0, 0x280000, NAME, Q],
                 'Wrong initially masked IRQ registration')
            self.trace.append('masked-irq')
        elif name == 'page_pool_alloc_frag':
            need(a[0] == POOL and a[2] == RX_BYTES and STACK <= a[1] <= SPTOP - 4 and
                 self.trace[-1] in ('masked-irq', 'first-descriptor') and self.fragments < N - 1,
                 'Unexpected or unbounded RX refill')
            index = self.fragments
            meta = PAGE_META + 64 * index
            write(cpu, a[1], 0)
            write(cpu, meta + 32, PAGE_DMA + 4096 * index, 8)
            self.fragments += 1
            return meta
        elif name == 'napi_enable':
            need(a[0] == NAPI and len(self.posts) == N - 1, 'NAPI enabled before refill')
            self.trace.append('napi-enable')
        else:
            raise ValueError(f'Unmodeled kernel call {name} at {site}')
        return 0

    def store(self, cpu, _, address, size, value, __):
        pc = cpu.reg_read(PC)
        index, field = divmod(address - DESC, STRIDE)
        need(self.core.function(pc) == 'mt76_npu_fill_rx_queue' and len(self.regs) == 4,
             'Ring changed outside the executed refill after base install')
        if field == 12:
            need(size == 4 and index == len(self.posts) and value == PAGE_DMA + index * 4096,
                 'Wrong native descriptor address store')
            if not index:
                self.trace.append('first-descriptor')
            self.posts.append(dict(**self.site(self.core, pc), slot=index, address=hex(address), page_dma=hex(value)))

    def run(self):
        cpu = self.cpu
        need(not any(cpu.mem_read(REG_BASE + RX0, 16)) and not any(cpu.mem_read(Q, 128)),
             'RX0 state was seeded')
        for name, args in (('mt76_dma_attach', (DEV,)), (RX_INIT, (DEV, Q))):
            for reg, value in zip(A, args):
                cpu.reg_write(reg, value)
            cpu.reg_write(SP, SPTOP)
            cpu.reg_write(A[30], END)
            try:
                cpu.emu_start(self.core.symbols[name], END, timeout=2_000_000, count=60_000)
            except BaseMismatch as error:
                need(self.forged and error.event['text_offset'] == '0xc24' and
                     error.event['value'] == hex(self.bus_address + 4096) and len(self.regs) == 3
                     and read(cpu, REG_BASE + RX0) == 0 and not self.posts, 'Wrong forged-base failure boundary')
                return dict(rejected=str(error), expected_dma=hex(error.expected), attempted=error.event,
                            base_installed=False, posted=0)
            need(cpu.reg_read(PC) == END and cpu.reg_read(SP) == SPTOP and not self.locks,
                 f'Incomplete native call {name}, PC={cpu.reg_read(PC):#x}')
        need(not self.forged and cpu.reg_read(A[0]) == 0 and read(cpu, DEV + 16104, 8) == self.core.ops,
             'RX0 did not return success with the relocated DMA ops')
        need(all(name in self.native for name in (*CORE_FUNCS, ALLOC, GET_QUEUE)), 'Missing native body')
        need(self.trace == ['coherent-allocation', 'page-pool-create', 'base-installed', 'masked-irq',
                            'first-descriptor', 'napi-enable'] and self.fragments == len(self.posts) == N - 1,
             'Wrong native install/refill order')
        expected = b''.join(struct.pack('<6I', 0, 0, 0, PAGE_DMA + i * 4096, 0, 0) for i in range(N - 1))
        expected += bytes(STRIDE)
        need(cpu.mem_read(DESC, len(expected)) == cpu.mem_read(self.bus_address, len(expected)) == expected and
             read(cpu, Q + 42, 2) == N - 1 and read(cpu, Q + 44, 2) == 0 and read(cpu, Q + 52) == N - 1,
             'CPU/DMA alias or ring cursor mismatch')
        need(read(cpu, REG_BASE + RX0) == self.bus_address and read(cpu, Q + 96) == RX0,
             'Final register state differs from native install')
        return dict(allocation=self.allocation, queue=dict(address=hex(Q), id=QID, provider_index=0, depth=N, stride=STRIDE),
                    order=self.trace, register_writes=self.regs, posted=len(self.posts), first_descriptor=self.posts[0],
                    first_descriptor_hex=expected[:STRIDE].hex(), dma_view_verified=True,
                    native=self.native, modeled_kernel_calls=dict(self.calls))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', help='fresh directory name below the mounted live-owner scratch path')
    args = parser.parse_args()
    need(re.fullmatch(r'rx-install-[a-z0-9][a-z0-9-]{0,39}', args.run), 'Use a fresh rx-install-* run name')
    need(MOUNT.is_mount() and SCRATCH.is_dir() and not SCRATCH.is_symlink(), 'Mounted live-owner scratch required')
    os.umask(0o077)
    out = SCRATCH / args.run
    out.mkdir(mode=0o700)
    radio, provider = checked_inputs()
    core = Image(radio, CORE, CORE_FUNCS)
    provider = Image(provider, PROVIDER, (ALLOC, GET_QUEUE))
    rows = [Witness(core, provider, address).run() for address in (0x86110000, 0x86920000)]
    negative = Witness(core, provider, 0x86110000, forged=True).run()
    receipt = dict(inputs={str(p.relative_to(ROOT)): pin for p, pin in INPUTS.items()}, cases=rows,
                   forged_base=negative, limitations=[
                       'Checked provider/endpoint state and IRQ capability fields are modeled preconditions.',
                       'Kernel locks, coherent allocation, page pool, regmap, IRQ and NAPI primitives are modeled.',
                       'Only the RX0 caller, selected mt76 helpers, provider allocator and queue getter execute natively.',
                       'No RX1, PCI probe, mailbox, RV32, original boot ordering, physical DMA or board execution.',
                   ])
    with (out / 'receipt.json').open('x') as f:
        json.dump(receipt, f, indent=2)
        f.write('\n')
    print(f'RX0: two native base installations, 511 posts each, forged base rejected. {out / "receipt.json"}')


if __name__ == '__main__':
    main()
