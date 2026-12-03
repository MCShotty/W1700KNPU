"""Run the selected primary PCI probe with one synthetic endpoint and explicit kernel services."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import tempfile

from native_link import HERE, MODULES, cold, g, l, make, need
from probe_arm import Probe, hc, P, MT, EP, LIFE, DMA_DEV, rd, put
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE

BAR, BAR_SIZE = 0x20000000, 0x100000
PDEV, BUS, ID, MAPS = EP-0xc8, 0x42400000, 0x42401000, 0x42402000
HW, WIPHY, OF, PLATFORM = 0x42403000, 0x42404000, 0x42405000, DMA_DEV-16
HEAP, IRQ = 0x60000000, 47
PAIR = g.S/'dec03-r38728-cold-probe/pair-main-a'
LOADER = 'c327c68910e270d20abcd5b71b6ea87d5a131298881c2da119410bf37b503048'


def published():
    pub = json.loads(g.j.checked(PAIR/'publication/gate-loader/result.json', LOADER))
    need(pub['passed'] and len(pub['cases']) == 60 and len(pub['rejected_mutants']) == 8,
         'Unqualified loader')
    return [g.j.checked(PAIR/'publication/gate-loader/nominal'/n, pub['publication_output'][n])
            for n in ('CODE-copied.bin', 'DATA-published.bin')]


class Host(Probe):
    def __init__(self, elfs, hooks, data, stop, fault=None, peer=None):
        plan = list(struct.iter_unpack('<II', data[0x6300:0x6330]))
        identity, = struct.unpack_from('<Q', data, 0x63a0)
        super().__init__(elfs, hooks, plan, identity, peer)
        u = self.u
        # The provider has already been published by the loader. The radio is
        # completely fresh: the native PCI caller must create all its pointers.
        u.mem_write(MT, bytes(0x10000))
        u.mem_map(EP-0x1000, 0x2000)
        u.mem_map(BUS, 0x10000)
        u.mem_map(PLATFORM & ~4095, 0x2000)
        u.mem_map(BAR, BAR_SIZE)
        for addr, x, width in ((PDEV+16, BUS, 8), (PDEV+60, 0x14c3, 2),
                               (PDEV+62, 0x7990, 2), (ID, 0x14c3, 4), (ID+4, 0x7990, 4),
                               (PDEV+916, IRQ, 4), (PDEV+920, BAR, 8),
                               (PDEV+928, BAR+BAR_SIZE-1, 8), (PDEV+944, 0x200, 8),
                               (MAPS, BAR, 8), (EP+80, ID+128, 8), (EP+600, OF, 8),
                               (PLATFORM+136, P, 8)):
            put(u, addr, x, width)
        u.mem_write(ID+128, b'0000:00:00.0\0')
        u.mem_map(hooks['kmalloc_caches'], 0x2000)
        self.cache128 = hooks['kmalloc_caches']+4096
        put(u,hooks['kmalloc_caches']+0x38,self.cache128,8)
        put(u,P+712,self.sym['airoha_npu_wlan_queue_addr_get'][0],8)
        self.stop, self.fault, self.reached = stop, fault, False
        self.queue_fixture = None
        self.kcalls, self.seen, self.bar_writes, self.events = Counter(), [], [], []
        self.heap, self.buffers = HEAP, {}
        self.retargs = None
        trace = ('mt7996_pci_probe', 'mt7996_mmio_probe', 'mt76_alloc_device', 'mt76_mmio_init',
                 'mt7996_wfsys_reset', 'mt76_npu_init', 'airoha_npu_get',
                 'airoha_npu_wlan_bind_endpoint_session',
                 'mt7996_register_device', 'mt7996_dma_init', 'mt7996_init_tx_queues',
                 'mt76_connac_init_tx_queues', 'mt76_init_queue', 'mt76_dma_alloc_queue',
                 'airoha_npu_wlan_alloc_queue_mem', 'mt7996_npu_rx_queues_init', 'mt7996_mcu_init')
        for name in trace:
            addr = self.sym[name][0]
            def hit(cpu, pc, width, _, name=name):
                self.seen.append(name); self.events.append(name)
                if name == 'mt7996_init_tx_queues' and self.stop == 'tx0-failed':
                    end = cpu.reg_read(l.A[30])
                    def returned(vm, pc, size, _):
                        self.reached = True
                        self.retargs = [vm.reg_read(x) for x in l.A[:4]]
                        vm.emu_stop()
                    cpu.hook_add(UC_HOOK_CODE, returned, begin=end, end=end)
                if (name == self.stop or (self.stop == 'tx0-installed' and name == 'mt76_init_queue'
                                          and self.seen.count(name) == 2)):
                    self.reached = True
                    self.retargs = [cpu.reg_read(x) for x in l.A[:4]]
                    cpu.emu_stop()
            u.hook_add(UC_HOOK_CODE, hit, begin=addr, end=addr)
        def bar(cpu, access, address, size, value, _):
            need(size == 4, 'Unexpected width of radio MMIO store')
            self.bar_writes.append((address-BAR, value))
        u.hook_add(UC_HOOK_MEM_WRITE, bar, begin=BAR, end=BAR+BAR_SIZE-1)
        def invalid(cpu, access, address, size, value, _):
            raise ValueError(f'Unmapped guest access {address:#x}/{size} from {self.where(cpu.reg_read(l.PC))}')
        u.hook_add(UC_HOOK_MEM_INVALID, invalid)

    def where(self, addr):
        return next((f'{n}+{addr-a:#x}' for n, (a, size) in self.sym.items() if a <= addr < a+size), hex(addr))

    def alloc(self, size):
        need(0 < size <= 0x400000, 'Unexpected kernel allocation size: '+str(size))
        a = self.heap
        length = (size+4095) & ~4095
        need(a+length < 0x70000000, 'Synthetic heap exhausted')
        self.u.mem_map(a, length, 3)
        self.heap += length+4096
        self.buffers[a] = (size, length)
        return a

    def external(self, name, args):
        u = self.u
        a, b, c, d, e, f, _ = [u.reg_read(x) for x in l.A[:7]]
        self.kcalls[name] += 1
        if name in ('pcim_enable_device','pcim_iomap_regions','dma_set_mask','dma_set_coherent_mask',
                    'try_module_get','pci_dev_get','pci_alloc_irq_vectors','devm_request_threaded_irq'):
            self.events.append(name)
        value = 0
        if self.queue_fixture and self.queue_fixture.external(name,(a,b,c,d,e,f,_)):
            return True
        if name in ('mutex_lock', 'mutex_unlock'):
            if name == 'mutex_lock':
                need(a not in self.lock, 'Recursive mutex'); self.lock.append(a)
            else:
                need(self.lock and self.lock.pop() == a, 'Unbalanced mutex')
        elif name in ('pcim_enable_device', 'pcim_iomap_regions', 'pci_set_master', 'pcim_iomap_table'):
            need(a == PDEV, 'Wrong PCI function: '+name)
            if name == 'pcim_iomap_regions': need((b,c) == (1,ID+128), 'Wrong PCI BAR request')
            if name == 'pcim_iomap_table': value = MAPS
            if self.fault == name: value = -5
        elif name in ('dma_set_mask', 'dma_set_coherent_mask'):
            bits = 36 if name == 'dma_set_mask' else 32
            need((a,b) == (EP,(1<<bits)-1), 'Unexpected DMA mask')
            if self.fault == name: value = -5
        elif name == 'pcie_capability_read_word':
            need(a == PDEV and b == 16, 'Unexpected ASPM lookup'); put(u,c,0,2)
        elif name == 'ieee80211_alloc_hw_nm':
            need(45000 < a <= 65536 and b and not c and not rd(u, MT, 8), 'Invalid mac80211 private allocation')
            if self.fault != name:
                put(u,HW+96,MT,8); put(u,HW+80,WIPHY,8); value = HW
        elif name in ('__mutex_init','__init_waitqueue_head','timer_init_key','tasklet_setup',
                      'disable_work','_dev_info','_dev_notice','_dev_warn'):
            pass
        elif name == 'alloc_workqueue_noprof': value = self.alloc(512)
        elif name == 'devm_kmemdup':
            need(a == EP and 0 < c <= 1024, 'Unexpected bus-ops clone')
            value = self.alloc(c); u.mem_write(value, bytes(u.mem_read(b,c)))
        elif name == 'pci_dev_present': value = 0
        elif name == 'msleep':
            need(a == 20, 'Unexpected reset delay')
        elif name == 'try_module_get': value = 1
        elif name == '__of_parse_phandle_with_args':
            need(a == OF and not c and not d and not e, 'Wrong NPU DT lookup')
            put(u,f,OF+256,8)
        elif name == 'of_find_device_by_node':
            need(a == OF+256, 'Wrong NPU platform node'); value = PLATFORM
        elif name == 'device_link_add':
            need((a,b,c) == (EP,DMA_DEV,16), 'Wrong NPU supplier link'); value = self.alloc(256)
        elif name == 'pci_dev_get':
            need(a == PDEV, 'Wrong retained PCI endpoint'); value = PDEV
        elif name == 'pci_alloc_irq_vectors':
            need((a,b,c,d) == (PDEV,1,1,7), 'Unexpected PCI vector allocation'); value = 1
        elif name == 'devm_request_threaded_irq' and b == IRQ:
            need((a,c,d,e,_) == (EP,self.sym['mt7996_irq_handler'][0],0,0x200080,MT),
                 'Wrong primary PCI IRQ registration')
        else:
            try:
                return super().external(name, args)
            except Exception as exc:
                raise ValueError(name+' from '+self.where(u.reg_read(l.A[30])-4)) from exc
        u.reg_write(l.A[0], value & ((1<<64)-1))
        u.reg_write(l.PC, u.reg_read(l.A[30]))
        return True

    def execute(self):
        u = self.u
        for reg, v in zip(l.A, (PDEV, ID)): u.reg_write(reg,v)
        u.reg_write(l.SP, hc.SPTOP); u.reg_write(l.A[30],l.END)
        try:
            u.emu_start(self.sym['mt7996_pci_probe'][0], l.END, count=12_000_000)
        except Exception as exc:
            raise RuntimeError(f'{self.where(u.reg_read(l.PC))} from {self.where(u.reg_read(l.A[30])-4)}; '
                               f'last native={self.seen[-5:]}; args={[hex(u.reg_read(x)) for x in l.A[:4]]}') from exc
        rc = None if self.reached else hc.s32(u.reg_read(l.A[0]))
        need(self.reached or u.reg_read(l.PC) == l.END and u.reg_read(l.SP) == hc.SPTOP, 'Incomplete PCI call')
        return dict(boundary=self.stop if self.reached else None, return_code=rc, trace=self.seen,
                    kernel=dict(self.kcalls), bar_writes=self.bar_writes, arguments=self.retargs,
                    events=self.events)


def suite(out):
    _, data = published()
    with tempfile.TemporaryDirectory() as tmp:
        elfs,hooks,bindings = make(Path(tmp))
        result = {}
        for fail in ('pcim_enable_device','pcim_iomap_regions','dma_set_mask','dma_set_coherent_mask',
                     'ieee80211_alloc_hw_nm',None):
            host = Host(elfs,hooks,data,'mt76_npu_init',fail)
            row = host.execute()
            if fail:
                need(row['return_code'] == (-12 if fail == 'ieee80211_alloc_hw_nm' else -5)
                     and not {'mt76_npu_init','airoha_npu_wlan_bind_endpoint_session','pci_dev_get'}
                     .intersection(host.events) and not host.lock, 'Failure crossed owner gate')
                if fail in ('pcim_enable_device','pcim_iomap_regions','dma_set_mask','dma_set_coherent_mask'):
                    need('mt76_alloc_device' not in host.events, 'Failed PCI setup created a radio')
            else:
                need(row['arguments'] == [MT,BAR,BAR_SIZE,2] and not host.lock and
                     rd(host.u,MT+2272,8) == rd(host.u,MT+2280,8) == EP and
                     rd(host.u,MT+26460) >> 16 == 0x7990 and not rd(host.u,MT+26824,8),
                     'Wrong native radio at provider entry')
            result[fail or 'primary'] = row
        doc = dict(cases=result, modules={p.name:h for p,h,*_ in MODULES},
                   linked_driver_exports=len(bindings), hardware=False, loader=LOADER)
        if out: out.write_text(json.dumps(doc,indent=2)+'\n')
        print('PCI cases:',len(result),'native driver exports:',len(bindings),flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(); p.add_argument('--out',type=Path)
    suite(p.parse_args().out)
