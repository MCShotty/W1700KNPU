"""The kernel allocation/MMIO boundary for TX0. The four drivers own queue construction."""
import ctypes
import struct

from native_link import g, l, need
from pci_owner import BAR, BAR_SIZE, DMA_DEV, EP, LIFE, MT, P, hc, put, rd
from ring_contract import expected_writes
from verify_coherent_budget import first_fit, order_pages


class TxQueue:
    def __init__(self, host, peer, fault=None):
        self.host, self.u, self.peer, self.fault = host,host.u,peer,fault
        self.q = self.entry = self.desc = self.dma = 0
        self.regs, self.values = [], {}
        self.bitmap = 1  # loader-owned control mailbox at the first page of the dedicated window
        self.calls = []
        self.backing = None

    def external(self, name, args):
        u, arm = self.u, self.host
        a,b,c,d,e,f,k = args
        if name == '__kmalloc_cache_noprof':
            need(a == arm.cache128 and c == 128 and self.q == 0 and
                 arm.lock == [MT+26992], 'Wrong retained queue-object allocation')
            self.q = 0 if self.fault == 'object' else arm.alloc(c)
            answer = self.q
        elif name == '__kvmalloc_node_noprof':
            need(self.q and not self.entry and a == 40*1024 and
                 rd(u,LIFE+2248) == 0 and arm.lock == [MT+26992, P+1264],
                 'Wrong CPU-only TX0 bookkeeping allocation')
            self.entry = 0 if self.fault == 'entry' else arm.alloc(a)
            answer = self.entry
        elif name == 'dma_alloc_attrs':
            need(self.q and self.entry and not self.desc and a == DMA_DEV and b == 208*1024 and
                 l.STACK <= c < hc.SPTOP and rd(u,LIFE+2248) == 0 and
                 arm.lock == [MT+26992,P+1264], 'Wrong TX0 coherent allocator or lifetime')
            if self.fault == 'descriptor':
                answer = 0
            else:
                count = order_pages(b,4096)
                start,self.bitmap = first_fit(self.bitmap,4096,count)
                self.dma,self.desc = 0x83000000+4096*start,0x48000000
                self.backing = ctypes.create_string_buffer(count*4096)
                ptr = ctypes.addressof(self.backing)
                u.mem_map_ptr(self.desc,count*4096,3,ptr)
                if self.peer:
                    self.peer.h.cpu.mem_map_ptr(g.alias(self.dma),count*4096,3,ptr)
                put(u,c,self.dma,8)
                answer = self.desc
        elif name == 'kvfree':
            need(self.fault == 'descriptor' and self.entry and a == self.entry and not self.desc,
                 'Free of unowned bookkeeping')
            _,length = arm.buffers.pop(a)
            u.mem_unmap(a,length); self.entry = 0; answer = 0
        elif name in ('regmap_write','regmap_read') and 0x30d0a0 <= b < 0x30d0b0:
            need(a == l.REGMAP and not arm.lock and self.desc and self.entry and
                 rd(u,LIFE+2248) == 1 and rd(u,self.q+104,8) == self.dma and
                 bytes(u.mem_read(LIFE+320,40)) ==
                 struct.pack('<5Q',self.desc,self.dma,self.entry,1024*208,1024*40),
                 'NPU register access before queue storage ownership')
            address = 0x1e900000+b
            if name == 'regmap_write':
                self.values[b] = c
                if self.peer: self.peer.h.put32(address,c)
                v = c
            else:
                v = self.peer.h.get32(address) if self.peer else self.values.get(b,0)
                put(u,c,v)
            self.regs.append((name,b,v)); answer = 0
        else:
            return False
        self.calls.append(name)
        u.reg_write(l.A[0],answer); u.reg_write(l.PC,u.reg_read(l.A[30]))
        return True

    def result(self):
        host,u = self.host,self.u
        aliases = [rd(u,MT+64+8*i,8) for i in range(5)]
        count = rd(u,MT+27240)
        first = rd(u,MT+0xd32*8,8)
        need((count,first) == (int(bool(self.q)),self.q), 'Wrong native queue-object owner')
        if self.fault and self.q:
            need(not any(rd(u,self.q+off,size) for off,size in ((48,4),(16,8),(32,8),(104,8))),
                 'A failed queue retained consumer-visible storage')
        if self.fault:
            need(host.retargs[0] & 0xffffffff == 0xfffffff4 and not any(aliases) and
                 not rd(u,LIFE+2248) and self.bitmap == 1 and not self.regs and
                 not self.desc and not self.entry and bool(self.q) == (self.fault != 'object')
                 and self.calls.count('kvfree') == int(self.fault == 'descriptor'),
                 'Failed allocation exposed or leaked descriptor memory')
            return dict(fault=self.fault,native_error=-12,retained_queue_objects=int(bool(self.q)),
                        retained_descriptors=0,registers=[],kernel=self.calls)
        need(self.q and aliases == [self.q]*5 and self.regs == expected_writes('tx',0,1024,self.dma),
             'Missing native TX0 aliases or wrong provider register order')
        need(self.bitmap.bit_count() == 65 and self.dma == 0x83040000 and
             rd(u,LIFE+2248) == 1 and rd(u,self.q+104,8) == self.dma, 'Wrong retained TX0 ring')
        # The NPU TX path mirrors the size/base into the physical radio ring as well.
        matches = [offset for offset,value in host.bar_writes if value == self.dma]
        need(len(matches) == 1 and 0 <= matches[0] < BAR_SIZE-8 and
             rd(u,self.q,8) == BAR+matches[0] and rd(u,self.q+46,1) == 21 and
             rd(u,self.q+48) == 1024 and rd(u,self.q+16,8) == self.entry and
             rd(u,self.q+32,8) == self.desc and rd(u,self.q+88,8) == MT and
             host.bar_writes[host.bar_writes.index((matches[0],self.dma))-1] == (matches[0]+4,1024),
             'Missing or out-of-order WFDMA ring 21 size/base mirror')
        if self.peer:
            h = self.peer.h
            need(self.peer.rings() == [self.dma,1024,0,0,0,0], 'Unexpected live firmware windows')
            end = self.desc+1024*208-4; alias = g.alias(self.dma)+1024*208-4
            need(rd(u,end) == h.get32(alias) == 0, 'Descriptor was initially dirty')
            put(u,end,0xf17e); need(h.get32(alias) == 0xf17e, 'Linux descriptor not visible to RV32')
            h.put32(alias,0x76); need(rd(u,end) == 0x76, 'RV32 descriptor not visible to Linux')
            put(u,end,0)
        return dict(ndesc=1024,descriptor_stride=208,entry_stride=40,coherent_bytes=1024*208,
                    reserved_pages=64,retained_queue_objects=1,retained_descriptors=1,
                    dma=self.dma,wfdma_offset=matches[0],queue_aliases=len(aliases),registers=self.regs,
                    shared_canary=bool(self.peer),kernel=self.calls)
