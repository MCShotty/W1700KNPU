"""Offline selected-TX7 oracle and differential test for primary_rx.c.

From the repository root, use the REPORT.md PYTHONPATH and the existing
selected TX7 manifest/CODE/DATA fixture paths (not qualify.py --export):
    python3 -B /path/to/test_primary_rx.py MANIFEST CODE DATA [--cc '...']
The C is linked at a guest-only address. No file in the selected pair is edited.
"""
import argparse
import json
from pathlib import Path
import shlex
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import NamedTuple

sys.path.insert(0, str(Path('research/checkpoints/2026-12-04-rx-delivery').resolve()))
from slow_rx import (CODE, DATA, MMIO, RINGS, STACK, STATS, STOP, R, RW, RX, PC,
                     PTR, CACHE, FLAG, TOP, put, rd, WORK, FREE, FENCE, FIFO,
                     FIFO_BASE, FIFO_CURSOR, FREE_IDS, LOCKPAGE, POOL, DEST,
                     LEN, SITE, WRITER, CompletionDevice, frame, need, sample)
from candidate import PRE
from dispatch import SAVED
from npu_image import RX_PUBLISH_PROFILE, RX_PUBLISH_SITE, elf, validate
from unicorn import (Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE,
                     UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ)
from unicorn.riscv_const import UC_RISCV_REG_MSTATUS

END, BUSY, EPILOGUE = CODE + 0xa5fa, CODE + 0xa5b6, CODE + 0xa4fa
RESUME = CODE + 0xa574
PAGE = CODE - 4096
U32 = 0xffffffff
CLEARED = b'\xff' * 4 + bytes(8)
PREIMAGE = bytes.fromhex('83270d00')
FENCE_BYTES = bytes.fromhex('0f00f00f')
OFFSETS = (0x14, 0x24, 0x28, 0x2c, 0x30, 0x6c, 0x8c, 0xec)


def jal(code, pc):
    word = int.from_bytes(code[pc-CODE:pc-CODE+4], 'little')
    need(word & 127 == 0x6f, f'Expected JAL at {pc:#x}')
    rel = (word >> 31 << 20) | (word >> 12 & 255) << 12 | (word >> 20 & 1) << 11 | (word >> 21 & 1023) << 1
    return (word >> 7 & 31), pc + rel - ((rel & (1 << 20)) << 1)


def check_overlay(code, data, manifest):
    validate(code, data, manifest)
    need(manifest['profile'] == RX_PUBLISH_PROFILE, 'Not the TX7 publication profile')
    (hook,) = [p for p in manifest['hooks'] if WORK <= p['site'] < END]
    target = hook['target']
    need((hook['site'], hook['symbol'], hook['component'], bytes.fromhex(hook['before'])) ==
         (BUSY, 'w1700k_rx0_defer', 'txdone', PREIMAGE) and jal(code, BUSY) == (0, target),
         'The stock RX0 failure load was not replaced by the real defer branch')
    need(jal(code, CODE+0xa570) == (1, SITE) and jal(code, CODE+0xa58c) == (1, FREE) and
         code[SITE-CODE:SITE-CODE+len(PRE)] == PRE, 'Selected publisher/source-return call sites')
    need(jal(code, RX_PUBLISH_SITE) == (0, FENCE) and
         code[FENCE-CODE:FENCE-CODE+12] == b'\xa2\x47' + FENCE_BYTES + b'\x1c\xc0' + FENCE_BYTES and
         jal(code, FENCE+12) == (0, RX_PUBLISH_SITE+4), 'TX7 owner/fence overlay')
    return target


def link(cc):
    with TemporaryDirectory(prefix='primary-rx-') as temp:
        script, output = Path(temp)/'guest.ld', Path(temp)/'primary.elf'
        script.write_text(f'''ENTRY(w1700k_rx_primary_consume)
SECTIONS {{ . = {PAGE:#x}; .text : {{ *(.text .text.*) }} }}
tx7_ring_submit = {SITE:#x};
tx7_source_return = {FREE:#x};
tx7_primary_defer_site = {BUSY:#x};
tx7_primary_epilogue = {EPILOGUE:#x};
''')
        subprocess.run(shlex.split(cc) + ['-march=rv32imac', '-mabi=ilp32', '-O2', '-std=c11',
                       '-ffreestanding', '-fno-builtin', '-fno-pic', '-fno-stack-protector',
                       '-msmall-data-limit=0', '-mno-relax', '-nostdlib', f'-Wl,-T,{script}',
                       str(Path(__file__).with_name('primary_rx.c')), '-o', str(output)], check=True)
        obj = elf(output)
        text = obj.get_section_by_name('.text')
        entry = obj['e_entry']
        need(text['sh_addr'] == PAGE and PAGE <= entry < PAGE + text['sh_size'] <= CODE and
             [s.name for s in obj.iter_sections() if s['sh_flags'] & 2 and s['sh_size']] == ['.text'],
             'Proposal was not linked as private guest text')
        return entry, text.data()


class Item(NamedTuple):
    id: int
    flow: int
    reason: int
    fragments: int
    segment: int
    last: int
    metadata: int

    def packed(self, owned):
        return struct.pack('<IHHHBB', self.id, self.flow, LEN, self.segment,
                           self.fragments*4 + self.last*2 + int(owned), self.reason)

    def args(self, g):
        return (0x87000080 + 0x800*self.id, LEN, g, self.flow, self.reason,
                self.fragments, self.segment, self.last, self.metadata)

    def payload(self):
        return frame('normal', self.id & 1)


A = Item(7, 0x0143, 1, 8, LEN, 1, 0x12340542)
B = Item(10, 0x8245, 9, 3, 71, 0, 0x9abc61e7)
C = Item(12, 0x0382, 1, 8, LEN, 1, 0xcafe0373)


class Guest:
    def __init__(self, code, data, target, proposal, g, q, h, items, owned=True, held=False):
        self.u = u = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        self.g, self.target, self.proposal, self.items = g, target, proposal, items
        self.entry = WORK if proposal is None else proposal[0]
        for a,n,p in ((CODE,(len(code)+4095)&~4095,RX), (DATA,65536,RW), (STOP,4096,RX),
                      (STACK,8192,RW), (STATS,12288,RW), (MMIO,4096,RW), (LOCKPAGE,4096,RW),
                      (FREE_IDS,32768,RW), (POOL,32768,RW), (DEST-4096,8192,RW),
                      *[(a,12288,RW) for a in RINGS], *[(a,8192,RW) for a in FIFO]):
            u.mem_map(a,n,p)
        u.mem_write(CODE,code); u.mem_write(DATA,data)
        if proposal is not None:
            u.mem_map(PAGE,4096,RX); u.mem_write(PAGE,proposal[1])
        u.emu_start(CODE+0x18,CODE+0x20,count=2)
        self.gp = self.r(3)
        need(self.gp == DATA+0x13a8, 'Wrong startup gp')
        for k in SAVED[1:]: u.reg_write(R[k], 0x51234500+k)
        self.saved = [self.r(k) for k in SAVED]
        for j in (0,1):
            put(u,PTR[j],STATS+4096*j); put(u,CACHE[j],0); put(u,FIFO_BASE[j],FIFO[j])
            put(u,FIFO_CURSOR[j],q if j==g else 0,2)
            put(u,MMIO+0x180+16*j,RINGS[j]&0x3fffffff); put(u,MMIO+0x188+16*j,h if j==g else 43)
        put(u,PTR[2],STATS+8192); put(u,FLAG,1,1); put(u,DATA+0x396c,POOL&0x3fffffff)
        put(u,DATA+0x1ba8,6); put(u,self.gp+0x7e0,FREE_IDS)
        put(u,self.gp+0x7d8,0x3fff,2); put(u,self.gp+0x7e4,7)
        self.free, self.idx, self.slot = FREE_IDS+2*0x3fff, MMIO+0x188+16*g, RINGS[g]+24*h
        put(u,self.free,0xffff,2); put(u,self.slot+12,0x87200000)
        self.queues = [FIFO[g]+12*((q+i)%512) for i in range(len(items))]
        for addr,item in zip(self.queues,items):
            u.mem_write(addr,item.packed(owned)); buf = POOL+0x800*item.id
            put(u,buf,item.metadata); u.mem_write(buf+0x80,item.payload())
        u.mem_write(DEST-4096,b'\x3c'*4096 + b'\xa5'*4096)
        u.mem_write(TOP-0x400,b'\x99'*0x400); u.reg_write(UC_RISCV_REG_MSTATUS,8)
        self.dev = CompletionDevice(SimpleNamespace(cpu=u,put32=lambda a,v:put(u,a,v),get32=lambda a:rd(u,a),
                                    pause_on_launch=False,fault_on_launch=False),channel=3,early_done=held,
                                    idle_at=None if held else 5)
        u.hook_add(UC_HOOK_CODE,self.instruction)
        for a,n,tag in ((STATS,12288,'stats'), (DATA,65536,'state'), (FREE_IDS,32768,'source-id'),
                        *[(a,12288,'slot') for a in RINGS], *[(a,8192,'fifo') for a in FIFO]):
            u.hook_add(UC_HOOK_MEM_WRITE,self.write,tag,begin=a,end=a+n-1)
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,self.io,begin=MMIO,end=MMIO+4095)
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,self.io,begin=LOCKPAGE,end=LOCKPAGE+4095)

    def r(self, k):
        return self.u.reg_read(R[k])

    def args(self):
        return (*[self.r(k) for k in range(10,18)], rd(self.u,self.r(2)))

    def instruction(self, u, pc, n, _):
        self.hits += int(pc == self.entry)
        if self.proposal is not None and WORK <= pc < END:
            need(pc == BUSY or EPILOGUE <= pc <= CODE+0xa516 or
                 (self.detouring and CODE+0xa4d0 <= pc <= CODE+0xa4dc), 'C ran stock FIFO policy')
        if pc == CODE+0x4212:
            need(bytes(u.mem_read(pc,4)) == bytes.fromhex('732540f1'), 'Wrong hart-ID instruction')
            u.reg_write(R[10],3); u.reg_write(PC,pc+4)
        elif pc == SITE:
            self.ring_link, self.ring_sp = self.r(1), self.r(2)
            need((self.ring_link == RESUME) if self.proposal is None else PAGE <= self.ring_link < CODE,
                 'Wrong primary publisher caller')
            self.trace.append(('submit',*self.args()))
        elif pc == self.ring_link:
            self.trace.append(('result',self.r(10))); self.ring_link = None
        elif pc == WRITER:
            need(self.r(2) == self.ring_sp-32, 'Publisher writer frame')
            self.trace.append(('writer',*self.args()))
        elif pc == BUSY:
            self.detouring = True
            self.trace.append(('busy-site', self.r(1), self.r(10), rd(u,self.r(2)),
                               *[self.r(k) for k in (8,9,*range(18,28))]))
        elif pc == self.target:
            self.trace.append(('defer',))
        elif pc in (FENCE+2,FENCE+8):
            need(bytes(u.mem_read(pc,4)) == FENCE_BYTES, 'Missing publication fence')
            self.trace.append(('fence',pc))
        elif pc == FREE:
            self.free_link = self.r(1); self.trace.append(('return-source',self.r(10)))
        elif pc == self.free_link:
            self.trace.append(('source-done',)); self.free_link = None

    def write(self, u, op, a, n, v, tag):
        if tag == 'slot':
            need(n==4 and a-self.slot in (0,4,8) and self.dev.finished and self.dev.copies==1 and
                 not self.dev.control&2, 'Descriptor store before completed copy or to wrong slot')
            tag = {0:'owner',4:'info',8:'extra'}[a-self.slot]
        if tag == 'source-id': need((a,n)==(self.free,2), 'Wrong native free-list slot')
        if tag == 'state' and a in FIFO_CURSOR: tag = 'cursor'
        self.trace.append((tag,a,n,v&((1<<(8*n))-1)))

    def io(self, u, op, a, n, v, _):
        if MMIO <= a < MMIO+4096:
            need(n==4 and a-MMIO not in (0x30,0x34,0x38), 'Partial MMIO or direct IRQ access')
            if op != UC_MEM_READ:
                need(a==self.idx, 'Unexpected MMIO write'); self.trace.append(('index',v&U32))
        elif op == UC_MEM_READ:
            need((a,n)==(LOCKPAGE+0xc18,4), 'Wrong semaphore owner read')
            v = 0x10300; put(u,a,v); self.trace.append(('sem',a,v))
        else:
            self.trace.append(('sem',a,v&U32))

    def arm(self, h, busy):
        put(self.u,RINGS[self.g]+24*((h+2)%512),int(busy),1)

    def step(self, plan):
        u,g = self.u,self.g
        q,h = rd(u,FIFO_CURSOR[g],2),rd(u,self.idx)
        stats = {(j,o):rd(u,STATS+4096*j+o) for j in (0,1) for o in OFFSETS}
        free = (rd(u,self.free,2),rd(u,self.gp+0x7d8,2),rd(u,self.gp+0x7e4))
        fifo = {a:bytes(u.mem_read(a,12)) for a in self.queues}
        dest, desc = bytes(u.mem_read(DEST,4096)),bytes(u.mem_read(self.slot,24))
        launches,copies = self.dev.launches,self.dev.copies
        self.trace = []; self.hits = 0; self.detouring = False; self.ring_link = self.free_link = None
        held = any(mode=='held' for mode,_ in plan)
        u.reg_write(R[1],STOP); u.reg_write(R[2],TOP); u.reg_write(R[10],g)
        u.emu_start(self.entry,STOP,count=1800 if held else 60000)
        need(self.hits==1 and (u.reg_read(PC)!=STOP if held else
             u.reg_read(PC)==STOP and self.r(2)==TOP and [self.r(k) for k in SAVED]==self.saved), 'Entry/return ABI')
        if held:
            need(self.dev.post_reads>15 and self.dev.control&2 and self.dev.done&8, 'Not actually held ACTIVE/DONE')

        order, submits, results, writes, clears, cursors, returned = [],[],[],[],[],[],[]
        busy = good = consumed = 0
        for mode,item in plan:
            a = FIFO[g]+12*q
            need(fifo[a]==item.packed(True), 'Wrong owned input fixture')
            abi = item.args(g); submits.append(abi); order.append('submit')
            if mode == 'held':
                order.append('writer'); continue
            results.append((0 if mode=='ok' else U32,))
            if mode == 'ok':
                good += 1; h = (h+1)%512; writes.append((h,))
                order += ['writer','extra','info','fence','owner','fence','index','result']
                dest = item.payload() + dest[LEN:]
            else:
                busy += 1; writes += [((h-1)%512,),(h,)]; order += ['index','index','result']
                if mode in ('retain','stock'):
                    order.append('busy-site')
                if mode == 'retain':
                    order.append('defer'); continue
            consumed += 1; fifo[a] = CLEARED; returned.append((item.id,))
            q = (q+1)%512; cursors.append((FIFO_CURSOR[g],2,q))
            clears += [(a,4,U32),(a+4,4,0),(a+8,2,0),(a+11,1,0),(a+10,1,0)]
            order += ['return-source','source-id','source-done'] + ['fifo']*5 + ['cursor']

        def vals(tag): return [e[1:] for e in self.trace if e[0]==tag]
        need([e[0] for e in self.trace if e[0] not in ('stats','state','sem')] == order and
             vals('submit')==submits and vals('result')==results and vals('index')==writes and
             vals('fifo')==clears and vals('cursor')==cursors and vals('return-source')==returned,
             'Wrong publisher/deferral/return sequence or payload ABI')
        writer = [(self.slot,*s[:2],*s[3:]) for s,(mode,_) in zip(submits,plan) if mode in ('ok','held')]
        need(vals('writer')==writer and vals('fence')==([(FENCE+2,),(FENCE+8,)] if good else []), 'Writer ABI/fences')
        if good:
            item = next(item for mode,item in plan if mode=='ok')
            need(rd(u,self.slot)&0x3fffffff == 1|(LEN<<1)|(LEN<<15)|(item.last<<29) and
                 rd(u,self.slot+4)&0xfc1fffff == item.flow|(item.reason<<16)|(item.fragments<<26) and
                 rd(u,self.slot+8)==item.metadata and rd(u,self.slot+12)==0x87200000 and
                 (self.dev.source,self.dev.destination,self.dev.length)==(item.args(g)[0],0x87200000,LEN),
                 'Copied packet data fields')
        else:
            need(bytes(u.mem_read(self.slot,24))==desc,'Changed unpublished descriptor')
        sem = [(LOCKPAGE+0x198,0x340),(LOCKPAGE+0xc18,0x10300),(LOCKPAGE+0xe18,0x300)]
        if returned:  # These fixtures free at most one source per guest execution.
            (source,), = returned
            free = source,0,8
            need(vals('source-id')==[(self.free,2,source)],'Did not publish the source ID')
        need(vals('sem')==(sem if returned else []) and (rd(u,self.free,2),rd(u,self.gp+0x7d8,2),
             rd(u,self.gp+0x7e4))==free, 'Source free-list/lock effects')
        need(rd(u,FIFO_CURSOR[g],2)==q and rd(u,self.idx)==h and
             all(bytes(u.mem_read(a,12))==v for a,v in fifo.items()), 'FIFO ownership/cursors')
        need((self.dev.launches-launches,self.dev.copies-copies)==(good+int(held),good) and
             bytes(u.mem_read(DEST-4096,8192))==b'\x3c'*4096+dest, 'Destination data/guards')
        for item in self.items:
            buf = POOL+0x800*item.id
            need(rd(u,buf)==item.metadata and bytes(u.mem_read(buf+0x80,LEN))==item.payload(),'Source modified')
        delta = dict(zip(OFFSETS,(consumed,len(plan),0,0,good,consumed-good,len(plan),busy)))
        for (j,o),old in stats.items():
            # Retained accounting at +0x6c is not assumed; compare the real hook's trace instead.
            if o==0x6c and j==g and any(mode=='retain' for mode,_ in plan): continue
            need(rd(u,STATS+4096*j+o)==(old+(delta[o] if j==g else 0))&U32,'Wrong group/offset accounting')
        return self.trace


def run(reference, manifest, cc='clang --target=riscv32-unknown-elf -fuse-ld=lld'):
    code,data = reference
    target = check_overlay(code,data,manifest)
    # Replay the existing primary oracle unchanged, on the selected pair only.
    for g in (0,1):
        sample(code,data,g,37,'busy','normal',0xa5)
        sample(code,data,g,511,'immediate','normal',0)
    proposal = link(cc)

    def replay(guest, steps):
        traces = []; old = set()
        for blocked,plan in steps:
            new = set(blocked)
            for h in sorted(old|new): guest.arm(h,h in new)
            old = new
            traces.append(guest.step(plan))
        return traces

    def compare(name, steps, *args, **kw):
        old,new = [replay(Guest(code,data,target,p,*args,**kw), steps) for p in (None,proposal)]
        need(old==new, f'{name}: selected/proposal trace mismatch')

    empty = ((),())
    compare('RX0 FIFO wrap then defer next', [((38,), (('ok',A),('retain',B)))], 0,511,37,(A,B))
    compare('RX1 one item, host wrap', [((), (('ok',C),))], 1,19,511,(C,B))
    compare('RX0 busy then available once', [((0,), (('retain',A),)), ((), (('ok',A),)), empty], 0,37,0,(A,))
    compare('RX1 busy drop then empty', [((37,), (('drop',B),)), empty], 1,511,37,(B,))
    for g in (0,1): compare('Unowned nonzero record', [empty], g,123,17,(A,), owned=False)
    compare('Held ACTIVE/DONE', [((), (('held',A),))], 0,37,37,(A,), held=True)

    # One-site stock-tail sensitivity control, NOT a stock boot or a new image.
    off = BUSY-CODE
    control = code[:off] + PREIMAGE + code[off+4:]
    replay(Guest(control,data,target,None,0,37,0,(A,)), [((0,), (('stock',A),))])
    print(f'Primary FIFO differential and stock-tail control passed (defer target {target:#010x})')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('manifest','code','data'): parser.add_argument(name,type=Path)
    parser.add_argument('--cc',default='clang --target=riscv32-unknown-elf -fuse-ld=lld')
    args = parser.parse_args()
    run((args.code.read_bytes(),args.data.read_bytes()),json.loads(args.manifest.read_text()),args.cc)
