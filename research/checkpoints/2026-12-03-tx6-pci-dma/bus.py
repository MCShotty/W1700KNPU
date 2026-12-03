"""Separate CPU bookkeeping, the provider's coherent window and streaming RX pages."""
import ctypes
import mmap
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PCI = HERE.parent/'2026-12-03-tx6-pci-ownership'
sys.path.insert(0,str(PCI))
from joined import Peer, Trace, published, MANIFEST, SELECTED_LOCK
from pci_owner import Host, BAR, DMA_DEV, EP, HW, LIFE, LOADER, MT, P, PAIR, PLATFORM, WIPHY, cold, g, hc, l, make, need, put, rd
from verify_coherent_budget import first_fit, order_pages

COHERENT = 0x83000000
COHERENT_HOST = 0x49000000
STREAM = 0x85000000
STREAM_HOST = 0x51000000
PAGE = 4096


def meta(va):
    return (((va+0x8000000000) >> 12) << 6)-0x140000000


class Memory:
    def __init__(self, host, peer):
        self.host, self.u, self.peer = host, host.u, peer
        self.bitmap = self.stream_pages = 0
        self.maps, self.allocs = [], []

    def share(self, va, dma, length, *, mailbox=False):
        need(length > 0 and (va|dma|length) % PAGE == 0, 'Unaligned DMA mapping')
        section = mmap.mmap(-1,length)
        ptr = ctypes.addressof(ctypes.c_char.from_buffer(section))
        self.maps.append(section)
        if mailbox and va == hc.BUF:
            self.u.mem_unmap(va,PAGE)
        self.u.mem_map_ptr(va,length,3,ptr)
        if self.peer:
            rv = self.peer.h.cpu
            addr = g.alias(dma)
            for lo,hi,_ in list(rv.mem_regions()):
                left,right = max(lo,addr),min(hi+1,addr+length)
                if left < right:
                    need(mailbox and dma in (COHERENT,COHERENT+PAGE) and (left,right) == (addr,addr+PAGE),
                         'Unexpected existing RV mapping: '+hex(left))
                    section[:PAGE] = bytes(rv.mem_read(addr,PAGE))
                    rv.mem_unmap(addr,PAGE)
            rv.mem_map_ptr(addr,length,3,ptr)

    def coherent(self, n, role, cpu=None):
        pages = order_pages(n,PAGE)
        i,bits = first_fit(self.bitmap,4096,pages)
        dma = COHERENT+i*PAGE
        va = cpu if cpu is not None else COHERENT_HOST+i*PAGE
        self.share(va,dma,pages*PAGE,mailbox=role=='mailbox')
        self.bitmap = bits
        self.allocs.append(dict(role=role,cpu=va,dma=dma,size=n,pages=pages))
        return va,dma

    def stream(self, n):
        # Sparse anonymous backing: only actually observed bytes consume RAM.
        pages = (n+63) & ~63
        i = self.stream_pages
        need(i+pages <= 0x5000,'Streaming window exhausted')
        self.stream_pages += pages
        va,dma = STREAM_HOST+i*PAGE,STREAM+i*PAGE
        self.share(va,dma,pages*PAGE)
        self.u.mem_map(meta(va),pages*64,3)
        return va,dma

    def canary(self, cpu, dma, off):
        need(self.peer is not None,'A diagnostic prefix cannot prove shared memory')
        rv = self.peer.h.cpu; x, y = cpu+off,g.alias(dma)+off
        saved = bytes(self.u.mem_read(x,4))
        need(bytes(rv.mem_read(y,4)) == saved,'Initial bytes differ between CPUs')
        self.u.mem_write(x,b'host'); need(bytes(rv.mem_read(y,4)) == b'host','Host write not shared')
        rv.mem_write(y,b'peer'); need(bytes(self.u.mem_read(x,4)) == b'peer','RV write not shared')
        self.u.mem_write(x,saved)
