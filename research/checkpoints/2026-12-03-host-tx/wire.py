"""Execute only bounded host-TX producer selection and normal RV32 consumer control flow."""
import argparse
import hashlib
import json
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from elftools.elf.elffile import ELFFile
from unicorn import (Uc, UC_ARCH_ARM64, UC_ARCH_RISCV, UC_MODE_ARM, UC_MODE_RISCV32,
                     UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ,
                     UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
from unicorn import arm64_const as arm, riscv_const as rv

ROOT = Path(__file__).resolve().parents[3]
STOCK = 'eef9e68ff3c7ef603ac36506dfdd0db832ad55cd3e17b709f46087ab9deba261'
CHECKED = ('e6bc914ccc087e963a431279fc5759006e7449183da63b97a4c4f9770ae6e525',
           'ad905cb06b54b4f3f84308895c8de1bf9296ccec799bc20ef5aef0d14e000512')
ORIGINAL = 'e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643'
CODE, DATA, MMIO, STOP = 0x84000000, 0x3e900000, 0x1ec0d000, 0x43000000
RINGS = (0x41000000, 0x41200000)
SIZE = 208
RW, RX = UC_PROT_READ | UC_PROT_WRITE, UC_PROT_READ | UC_PROT_EXEC
A = [getattr(arm, 'UC_ARM64_REG_X' + str(i)) for i in range(31)]
R = [getattr(rv, 'UC_RISCV_REG_X' + str(i)) for i in range(32)]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def checked(path, pin):
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == pin, 'Unexpected input: ' + path.name)
    return data


def put(uc, address, value, size=4):
    uc.mem_write(address, value.to_bytes(size, 'little'))


def rd(uc, address, size=4):
    return int.from_bytes(uc.mem_read(address, size), 'little')


def stock():
    file = ROOT / 'research/stock/elf/stock_hostadpt.ko'
    checked(file, STOCK)
    with file.open('rb') as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name('.text').data()
        table = elf.get_section_by_name('.symtab')
        rela = elf.get_section_by_name('.rela.text')
        calls = {r['r_offset']:table.get_symbol(r['r_info_sym']).name for r in rela.iter_relocations()
                 if r['r_info_type'] == 283}
    base, state, stats, ring = 0x100000, 0x200000, 0x201000, 0x300000
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    u.mem_map(base, (len(text) + 4095) & ~4095, RX)
    u.mem_write(base, text)
    u.mem_map(state, 0x4000, RW)
    u.mem_map(ring, 1024 * SIZE, RW)
    # Each slice starts after lock acquisition. The register getter returns the modeled consumer.
    selectors = [(0x1be8, 0x1bec, 0x1c50, 0x1d8c, 56, 96, 24),
                 (0x19bc, 0x19c0, 0x1ab8, 0x1a40, 60, 104, 16)]
    counts = [0, 0]
    for lane, (start, get, busy, send, head_off, base_off, stats_off) in enumerate(selectors):
        require((calls[get], calls[send]) == ('get_npu_hostadpt_reg', 'enque_to_hostapdt_tx'), 'Wrong OEM calls')
        put(u, state + base_off, ring, 8)
        put(u, state + stats_off, stats, 8)
        for head in (0, 27, 1023):
            for free in (1, 4, 5, 6, 9, 1024):
                for owner in (0, 1):
                    consumer = (head + free) % 1024
                    put(u, state + head_off, head)
                    put(u, ring + head * SIZE, owner)
                    u.reg_write(A[20], state)
                    events = []
                    def fetch(uc, pc, size, unused):
                        off = pc - base
                        if off == get:
                            require(uc.reg_read(A[0]) == 0xac + lane * 16, 'Wrong consumer selector')
                            events.append('consumer')
                            uc.reg_write(A[0], consumer)
                            uc.reg_write(arm.UC_ARM64_REG_PC, pc + 4)
                        elif off in (busy, send):
                            events.append('publish' if off == send else 'busy')
                            if off == send:
                                require(uc.reg_read(A[1]) == ring + head * SIZE, 'Wrong selected OEM slot')
                            uc.emu_stop()
                    hook = u.hook_add(UC_HOOK_CODE, fetch)
                    u.emu_start(base + start, base + len(text), count=80)
                    u.hook_del(hook)
                    require(events == ['consumer', 'publish' if not owner and free > 5 else 'busy'], 'OEM selection mismatch')
                    counts[lane] += 1
    # Normal writer calls. Only memcpy and the DMA mapping call are supplied by the fixture.
    dst, skb, vendor, data = state + 0x400, state + 0x800, state + 0xc00, state + 0x1000
    vendor_bytes = bytes(range(192))
    u.mem_write(vendor, vendor_bytes)
    put(u, skb + 624, data, 8)
    require(calls[0x1888] == 'memcpy', 'Wrong OEM writer')
    written = 0
    for length in (64, 1500, 8191):
        for vlen in (32, 192):
            events = []
            u.mem_write(dst, bytes(SIZE))
            put(u, skb + 112, length)
            for i, val in enumerate((state, dst, skb, vendor, vlen)):
                u.reg_write(A[i], val)
            u.reg_write(arm.UC_ARM64_REG_SP, state + 0x3f00)
            u.reg_write(A[30], base + 0x100)
            def service(uc, pc, sz, unused):
                if pc == base + 0x1888:
                    args = [uc.reg_read(reg) for reg in A[:3]]
                    require(args == [dst + 16, vendor, vlen], 'Unexpected metadata copy')
                    uc.mem_write(args[0], bytes(uc.mem_read(vendor, vlen)))
                    events.append('copy')
                    uc.reg_write(arm.UC_ARM64_REG_PC, pc + 4)
                elif pc == base + 0x364:
                    require([uc.reg_read(r) for r in A[:4]] == [state, data, length, 1], 'Unexpected DMA request')
                    events.append('map')
                    uc.reg_write(A[0], 0x314000)
                    uc.reg_write(arm.UC_ARM64_REG_PC, uc.reg_read(A[30]))
            def write(uc, typ, addr, size, value, unused):
                if addr == dst + 4:
                    events.append('address')
                if addr == dst and value & 1:
                    events.append('owner')
            sh = u.hook_add(UC_HOOK_CODE, service)
            wh = u.hook_add(UC_HOOK_MEM_WRITE, write, begin=dst, end=dst + SIZE - 1)
            u.emu_start(base + 0x1850, base + 0x100, count=80)
            u.hook_del(sh)
            u.hook_del(wh)
            require(u.reg_read(arm.UC_ARM64_REG_PC) == base + 0x100 and
                    events == ['copy', 'map', 'address', 'owner'] and rd(u, dst + 4) == 0x314000 and
                    rd(u, dst) == ((length << 18) | (vlen << 1) | 1) and
                    rd(u, dst + 8, 8) == skb and u.mem_read(dst + 16, vlen) == vendor_bytes[:vlen],
                    'OEM writer did not publish the expected single span')
            written += 1
    return dict(elf=STOCK, admission_by_group=counts, writer=written)


def compiled_writer(module):
    with module.open('rb') as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name('.symtab')
        symbol, = table.get_symbol_by_name('mt76_npu_dma_add_buf')
        idx, start, length = [symbol[k] for k in ('st_shndx', 'st_value', 'st_size')]
        section = elf.get_section(idx)
        body = section.data()[start:start + length]
        rela = next(s for s in elf.iter_sections() if s['sh_type'] == 'SHT_RELA' and s['sh_info'] == idx)
        calls = {r['r_offset'] - start:table.get_symbol(r['r_info_sym']).name for r in rela.iter_relocations()
                 if start <= r['r_offset'] < start + length and r['r_info_type'] == 283}
        modinfo = elf.get_section_by_name('.modinfo').data().split(b'\0')
        vermagic, = [s.decode().split('=',1)[1] for s in modinfo if s.startswith(b'vermagic=')]
    require(set(calls.values()) == {'memcpy', '__dma_sync_single_for_device'} and len(calls) == 2 and
            vermagic.startswith('6.18.64 '), 'Unexpected compiled producer ABI')
    instructions = list(Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN).disasm(body, 0))
    release, = [i.address for i in instructions if (i.mnemonic, i.op_str) == ('dmb', 'oshst')]
    require(next(i for i in instructions if i.address == release + 4).mnemonic == 'str', 'Missing release store')
    # Offsets from this lock's AArch64 layout. Real instructions must read the planted arguments,
    # write exactly one 208-byte slot and update the observed queue head/outstanding fields.
    base, ram, ring, entry = 0x100000, 0x200000, 0x400000, 0x500000
    phy, dev, drv, dma, q, buf, cache = [ram + n * 0x1000 for n in range(7)]
    captures, rows = {}, []
    for group, depth in enumerate((1024,512)):
        for sync in (False,True):
            for pktlen in (1500,8191):
                u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
                u.mem_map(base,4096,RX)
                u.mem_write(base,body)
                u.mem_map(ram,0x10000,RW)
                u.mem_map(ring,depth * SIZE,RW)
                u.mem_map(entry,0xa000,RW)
                slot = depth - 1
                dst = ring + slot * SIZE
                metadata = 64 if group == 0 else 192
                vendor = bytes(range(metadata))
                payload = 0x281000 + group * 0x2000
                sentinel = 0x7230654a56801731
                for a,v,n in ((phy+8,dev,8),(dev+2248,drv,8),(dev+2280,dma,8),(drv+8,metadata,2),
                              (dma+696,0 if sync else 1<<37,8),(q+32,ring,8),(q+16,entry,8),
                              (q+42,slot,2),(q+48,depth,4),(q+52,20,4),(buf,payload,8),
                              (buf+8,pktlen,2),(cache+16,0x287000,8),(dst+8,sentinel,8)):
                    put(u,a,v,n)
                u.mem_write(cache-metadata,vendor)
                u.mem_write(entry+slot*40,b'\xff'*40)
                for r,v in zip(A,(phy,q,buf,cache)):
                    u.reg_write(r,v)
                u.reg_write(arm.UC_ARM64_REG_SP,ram+0xff00)
                end = base + 0xf00
                u.reg_write(A[30],end)
                events = []
                def exec_insn(uc, pc, width, unused):
                    off = pc - base
                    if off == release:
                        events.append('release')
                    elif off in calls:
                        args = [uc.reg_read(r) for r in A[:4]]
                        if calls[off] == 'memcpy':
                            require(args[:3] == [dst+16,cache-metadata,metadata], 'Wrong compiled TXWI copy')
                            uc.mem_write(args[0],bytes(uc.mem_read(args[1],args[2])))
                            events.append('copy')
                        else:
                            require(args == [dma,0x287000,metadata,1], 'Wrong compiled DMA handoff')
                            events.append('sync')
                        uc.reg_write(arm.UC_ARM64_REG_PC,pc+4)
                def desc_write(uc, kind, addr, width, val, unused):
                    require(width == 4 and addr in (dst,dst+4),'Unexpected coherent descriptor store')
                    events.append('owner' if addr == dst else 'address')
                u.hook_add(UC_HOOK_CODE,exec_insn)
                u.hook_add(UC_HOOK_MEM_WRITE,desc_write,begin=ring,end=ring+depth*SIZE-1)
                u.emu_start(base,end,count=160)
                expected = ['copy'] + (['sync'] if sync else []) + ['address','release','owner']
                require(events == expected and u.reg_read(arm.UC_ARM64_REG_PC) == end and
                        u.reg_read(A[0]) == slot and rd(u,q+42,2) == 0 and rd(u,q+52) == 21 and
                        rd(u,dst) == (pktlen<<18 | metadata<<1 | 1) and rd(u,dst+4) == payload and
                        rd(u,dst+8,8) == sentinel and bytes(u.mem_read(dst+16,metadata)) == vendor and
                        rd(u,entry+slot*40,8) == rd(u,entry+slot*40+8,8) == 0, 'Compiled host handoff mismatch')
                rows.append(dict(group=group,length=pktlen,events=events))
                if sync and pktlen == 1500:
                    captures[group] = bytes(u.mem_read(dst,SIZE))
    return captures, dict(module_sha256=hashlib.sha256(module.read_bytes()).hexdigest(),
                          function_sha256=hashlib.sha256(body).hexdigest(),vermagic=vermagic,
                          release_offset=release,calls=calls,cases=rows)


def firmware(pair, original, captures):
    code, data = (checked(pair / n, pin) for n, pin in zip(('CODE.bin', 'DATA.bin'), CHECKED))
    ref = checked(original, ORIGINAL)
    require(code[0xf638:0xf8be] == ref[0xf638:0xf8be], 'Selected poll/bootstrap bytes differ')
    sizes = (1024, 512)
    u = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    for addr, length, prot in ((CODE, (len(code) + 4095) & ~4095, RX), (DATA, 0x10000, RW),
                               (MMIO, 4096, RW), (0x42000000, 0x4000, RW), (STOP, 4096, RX)):
        u.mem_map(addr, length, prot)
    u.mem_write(CODE, code)
    u.mem_write(DATA, data)
    for lane, (ring, size) in enumerate(zip(RINGS, sizes)):
        u.mem_map(ring, size * SIZE, RW)
        put(u, MMIO + 0xa0 + 16 * lane, ring & 0x3fffffff)
        put(u, MMIO + 0xa4 + 16 * lane, size)
        put(u, MMIO + 0x180 + 16 * lane, 0x01400000 + lane * 0x100000)
    u.reg_write(R[1], STOP)
    u.emu_start(CODE + 0xf832, STOP, count=100)
    require(u.reg_read(rv.UC_RISCV_REG_PC) == STOP and
            tuple(rd(u, DATA + n) for n in (0x4718, 0x4714)) == RINGS and
            tuple(rd(u, DATA + n) for n in (0x4728, 0x4724)) == sizes, 'Real bootstrap did not cache host topology')
    put(u, DATA + 0x46e0, 0, 1)
    counts = []
    for lane, (ring, size) in enumerate(zip(RINGS, sizes)):
        cursor = DATA + 0x471c + 4 * lane
        stats = 0x42000000 + 0x800 * lane
        put(u, DATA + (0x1f18 if lane else 0x1f04), stats)
        results = []
        for name, start, owned, ok in [('empty', size - 1, 0, True), ('wrap', size - 1, 1, True),
                                       ('pair', size - 1, 2, True), ('defer', 13, 1, False), ('budget', 13, 129, True)]:
            u.mem_write(ring, bytes(size * SIZE))
            for j in range(owned):
                slot = ring + ((start + j) % size) * SIZE
                if name == 'wrap':
                    u.mem_write(slot,captures[lane])
                else:
                    put(u, slot, (1500 << 18) | (32 << 1) | 1)
                    put(u, slot + 4, 0x02400000 + j * 2048)
            put(u, cursor, start)
            put(u, MMIO + 0xa8 + lane * 16, start)
            put(u, MMIO + 0xac + lane * 16, start)
            submitted, mmio_reads, mmio_writes, polls = [], [], [], []
            def submit(uc, pc, sz, unused):
                submitted.append((uc.reg_read(R[10]), uc.reg_read(R[11])))
                if name == 'wrap':
                    require(bytes(uc.mem_read(submitted[-1][1],SIZE)) == captures[lane],
                            'Guest did not present the exact compiled-host descriptor')
                uc.reg_write(R[10], 0 if ok else 0xfffffff5)
                uc.reg_write(rv.UC_RISCV_REG_PC, uc.reg_read(R[1]))
            def io(uc, typ, addr, width, val, unused):
                (mmio_reads if typ == UC_MEM_READ else mmio_writes).append((addr, width, val))
            def poll(uc, typ, addr, width, val, unused):
                polls.append((addr, width))
            hs = [u.hook_add(UC_HOOK_CODE, submit, begin=CODE + 0xf0c4, end=CODE + 0xf0c4),
                  u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, io, begin=MMIO, end=MMIO + 4095),
                  u.hook_add(UC_HOOK_MEM_READ, poll, begin=ring, end=ring + size * SIZE - 1)]
            u.reg_write(R[1], STOP)
            u.reg_write(R[2], 0x42003f00)
            u.reg_write(R[10], lane)
            u.emu_start(CODE + 0xf638, STOP, count=12000)
            for hook in hs:
                u.hook_del(hook)
            calls = min(owned, 128)
            taken = calls if ok else 0
            idx = lambda j: (start + j) % size
            want = [(lane, ring + idx(j) * SIZE) for j in range(calls)]
            polled = calls + int(ok and calls < 128)
            require(u.reg_read(rv.UC_RISCV_REG_PC) == STOP and u.reg_read(R[10]) == int(taken > 0) and
                    submitted == want and polls == [(ring + idx(j) * SIZE, 4) for j in range(polled)] and
                    mmio_reads == [] and mmio_writes == [(MMIO + 0xac + lane * 16, 4, idx(j + 1)) for j in range(taken)]
                    and rd(u, cursor) == idx(taken), f'Consumer disagreement on group {lane}: {name}')
            results.append(dict(case=name, submitted=calls, advanced=taken, owner_reads=polled,
                                descriptor_from_compiled_host=name == 'wrap'))
        counts.append(results)
    return dict(code=CHECKED[0], data=CHECKED[1], original=ORIGINAL, sizes=sizes, groups=counts,
                poll_bootstrap_sha256=hashlib.sha256(code[0xf638:0xf8be]).hexdigest(),
                submit='modeled return only', hardware=False)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('checked_pair', type=Path)
    p.add_argument('original_code', type=Path)
    p.add_argument('mt76_module', type=Path)
    args = p.parse_args()
    captures, host = compiled_writer(args.mt76_module)
    print(json.dumps(dict(stock=stock(), host=host,
                          firmware=firmware(args.checked_pair, args.original_code, captures)), indent=2))
