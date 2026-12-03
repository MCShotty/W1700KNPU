"""Connect production queue-register publication to the retained RV32 startup wait.

Start at the ring subroutines, not at probe or reset. The Linux RX0 installer
and RV32 share the MMIO page, descriptor storage and page-pool storage.
"""
import ctypes
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / '2026-12-03-tx5-cold-inflight'))
import cold_bus as cold
import rx_install as rx
from ring_contract import expected_writes
from unicorn import (Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_MEM_READ,
                     UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE)
from unicorn import riscv_const as rv

g, l, need = cold.g, cold.l, cold.need
CODE, DEVICE, CACHE = 0x84000000, 0x1ec0d000, 0x3e904000
ENTRY, END = CODE+0xf832, CODE+0xfa00
BASE = 0x30d000
Q, WFDMA = 0x45000000, 0x45100000
RINGS = ('TX0', 'TX1', 'RX0', 'RX1')
OFFSETS = (0xa0, 0xb0, 0x180, 0x190)


def run_case(elfs, hooks, code, order, dma, images):
    a = l.Uc(l.UC_ARCH_ARM64, l.UC_MODE_ARM)
    symbols = l.install(a, elfs[0]) | l.install(a, elfs[1])
    for addr, n in ((l.MT, 0x10000), (l.P, 4096), (l.STACK, 0x4000),
                    (Q, 4096), (WFDMA, 4096), (l.SERV, 0x10000), (l.END, 4096)):
        a.mem_map(addr, n)
    provider = symbols['airoha_npu_wlan_queue_addr_get'][0]
    l.put(a, l.P+712, provider, 8)
    l.put(a, l.P+8, l.REGMAP, 8)
    l.put(a, l.MT+26824, l.P, 8)
    fw = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    fw.mem_map(CODE+0xf000, 4096, 5)
    fw.mem_write(CODE+0xf000, code[0xf000:0x10000])
    mmio_page = ctypes.create_string_buffer(4096)
    fw.mem_map_ptr(DEVICE, 4096, 3, ctypes.addressof(mmio_page))
    fw.mem_map(CACHE, 4096, 3)
    fw.reg_write(rv.UC_RISCV_REG_RA, END)
    fw.reg_write(rv.UC_RISCV_REG_PC, ENTRY)
    regs = {v:k for k,v in hooks.items()}
    traffic, reads, stages, seen_provider = [], [], [], []
    class SharedRx(rx.Witness):
        def alias(self, cpu_address, dma_address, size):
            super().alias(cpu_address, dma_address, size)
            fw.mem_map_ptr(g.alias(dma_address), size, 3, ctypes.addressof(self.backing[-1]))

        def service(self, name, args, site):
            ret = super().service(name, args, site)
            if name in ('regmap_read', 'regmap_write'):
                value = rx.read(self.cpu,args[2]) if name=='regmap_read' else args[2]
                traffic.append([name,args[1],value,int(site['text_offset'],16)])
            return ret

    rx0 = SharedRx(*images, dma[2])
    need(rx.REG_BASE+BASE==DEVICE, 'Wrong interconnect translation')
    rx0.cpu.mem_unmap(DEVICE,4096)
    rx0.cpu.mem_map_ptr(DEVICE,4096,3,ctypes.addressof(mmio_page))
    def service(cpu, pc, size, _):
        name = regs.get(pc)
        target, reg, x = [cpu.reg_read(r) for r in l.A[:3]]
        need(name in ('regmap_read','regmap_write') and target == l.REGMAP and
             any(BASE+off <= reg < BASE+off+16 for off in OFFSETS), 'Unexpected Linux service')
        addr = DEVICE+reg-BASE
        if name == 'regmap_write':
            l.put(fw, addr, x)
            value = x
        else:
            value = l.rd(fw, addr)
            l.put(cpu, x, value)
        traffic.append([name, reg, value, cpu.reg_read(l.A[30])-4-l.TEXT[0]])
        cpu.reg_write(l.A[0], 0)
        cpu.reg_write(l.PC, cpu.reg_read(l.A[30]))
    def mmio(cpu, access, address, size, value, _):
        need(access == UC_MEM_READ and size == 4 and address-DEVICE in (*OFFSETS,0xa4,0xb4),
             'Unexpected RV32 device access')
        reads.append([cpu.reg_read(rv.UC_RISCV_REG_PC), address])
    a.hook_add(UC_HOOK_CODE, service, begin=l.SERV, end=l.SERV+0xffff)
    a.hook_add(UC_HOOK_CODE, lambda *args:seen_provider.append(1), begin=provider, end=provider)
    fw.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, mmio, begin=DEVICE, end=DEVICE+4095)
    def call(name, *args):
        for r, value in zip(l.A,args):
            a.reg_write(r,value)
        sp = l.STACK+0x3fa0
        a.reg_write(l.SP,sp);a.reg_write(l.A[30],l.END)
        a.emu_start(symbols[name][0],l.END,count=3000,timeout=1_000_000)
        need(a.reg_read(l.PC)==l.END and a.reg_read(l.SP)==sp, 'Incomplete native '+name)
    def step(label, wait):
        start=len(reads)
        fw.emu_start(fw.reg_read(rv.UC_RISCV_REG_PC),END,count=160,timeout=1_000_000)
        events=reads[start:]
        if wait is not None:
            pc,addr = (ENTRY+4, DEVICE+0xb0) if wait=='TX1' else (CODE+0xf880, DEVICE+0x190)
            need(len(events)>=10 and all(row==[pc,addr] for row in events[-10:]) and
                 l.rd(fw, CACHE+0x72c,1)==0,'Firmware escaped '+wait+' or polled another register')
        else:
            need(fw.reg_read(rv.UC_RISCV_REG_PC)==END and l.rd(fw,CACHE+0x72c,1)==1,
                 'Firmware did not finish installing ring pointers')
        stages.append(dict(after=label, waiting=wait, recent_reads=events[-2:]))
    step('empty','TX1')
    done=set()
    for i in order:
        tx=i<2; k=i%2; n=1024 if i==0 else 512; off=OFFSETS[i]
        q=Q+i*128; direct=WFDMA+i*16
        t=len(traffic)
        if i == 2:
            rxrow = rx0.run()
            need(rx.GET_QUEUE in rxrow['native'] and rxrow['posted']==511, 'Missing native RX0 installation')
        else:
            for pos,value,width in ((0,direct,8),(48,n,4),(64,512+(0 if tx else 8)+k,2),
                                    (88,l.MT,8),(104,dma[i],8)):
                l.put(a,q+pos,value,width)
            call('mt76_npu_queue_setup',l.MT,q)
            need(l.rd(a,q+96)==BASE+off and not l.rd(fw,DEVICE+off),
                 'Linux queue setup should select, not populate, the register')
            call('mt76_dma_queue_reset',l.MT,q,1)
        observed=[tuple(row[:3]) for row in traffic[t:]]
        need(observed==expected_writes('tx' if tx else 'rx',k,n,dma[i]), 'Wrong register sequence: '+repr(observed))
        need((l.rd(a,direct),l.rd(a,direct+4))==((dma[i],n) if tx else (0,0)), 'Wrong WFDMA mirror')
        done.add(i)
        step(RINGS[i], 'TX1' if 1 not in done else ('RX1' if 3 not in done else None))
    cached = [l.rd(fw,CACHE+off) for off in (0x718,0x714,0x710,0x70c)]
    need(cached==[g.alias(d) for d in dma] and [l.rd(fw,CACHE+off) for off in (0x728,0x724)]==[1024,512]
         and len(seen_provider)==3,'Wrong cached ring owners or sizes')
    desc = bytes(fw.mem_read(cached[2], rx.N*rx.STRIDE))
    need(desc==bytes(rx0.cpu.mem_read(rx.DESC,len(desc))) and
         int.from_bytes(desc[12:16],'little')==rx.PAGE_DMA,'Cached RX0 is not the posted Linux ring')
    # A reversible test of shared bytes, not a firmware packet or peripheral write.
    page=g.alias(int.from_bytes(desc[12:16],'little'))
    for linux_addr,guest_addr in ((rx.DESC+511*rx.STRIDE,cached[2]+511*rx.STRIDE),
                                  (rx.PAGE+72,page+72)):
        need(l.rd(fw,guest_addr,1)==l.rd(rx0.cpu,linux_addr,1)==0,'Unexpected canary value')
        l.put(rx0.cpu,linux_addr,0x5a,1)
        need(l.rd(fw,guest_addr,1)==0x5a,'Linux write not visible to RV32')
        l.put(fw,guest_addr,0xa7,1)
        need(l.rd(rx0.cpu,linux_addr,1)==0xa7,'RV32 write not visible to Linux')
        l.put(fw,guest_addr,0,1)
        need(l.rd(rx0.cpu,linux_addr,1)==0,'Canary did not restore')
    return dict(order=[RINGS[i] for i in order], stages=stages, dma=dma, cached=cached,
                linux_regmap=traffic, provider_calls=len(seen_provider)+1,
                rx0_posted=rxrow['posted'],rx0_allocation=rxrow['allocation'],
                descriptor_sha256=cold.sha(desc),shared_ring_and_page_canaries=True)


def run():
    from full_activation import LOCK
    lock=json.loads(g.j.checked(cold.ROOT/'firmware/source-lock.json', LOCK))
    stamp=json.loads(g.j.checked(cold.PUB/'result.json',cold.LOADER))
    pin=stamp['publication_output']['CODE-copied.bin']
    need(pin==lock['checked_npu_pair']['code'],'Not selected published CODE')
    code=g.j.checked(cold.PUB/'nominal/CODE-copied.bin',pin)
    ppin=json.loads(g.j.checked(cold.i.BUILD/'result.json',cold.i.KRESULT))['builds']['corrected']['ko_sha256']
    radio,provider=rx.checked_inputs()
    images=rx.Image(radio,rx.CORE,rx.CORE_FUNCS),rx.Image(provider,rx.PROVIDER,(rx.ALLOC,rx.GET_QUEUE))
    with tempfile.TemporaryDirectory() as tmp:
        elfs,hooks=l.make(Path(tmp),cold.i.BUILD/'corrected/airoha_npu.ko',ppin)
        cases=[]
        for order,base in (((0,1,2,3),0x89100000),((2,3,0,1),0x8a400000)):
            cases.append(run_case(elfs,hooks,code,order,[base+i*0x40000 for i in range(4)],images))
    return dict(source_lock=LOCK,code_sha256=pin,radio_sha256=l.RADIO_PIN,provider_sha256=ppin,
                entry=ENTRY, cases=cases,regmap_modeled=True,allocator_modeled=True,
                full_probe=False, hardware=False)


if __name__=='__main__':
    print(json.dumps(run(), indent=2))
