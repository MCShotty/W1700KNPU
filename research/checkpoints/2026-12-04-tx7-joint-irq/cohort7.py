"""Run Linux r7 and the selected loader-published TX7 pair from reset on a common owner."""
from contextlib import ExitStack
from functools import partial
from hashlib import sha256
from pathlib import Path
import sys
import runpy
from unittest.mock import patch

i=runpy.run_path(str(Path(__file__).resolve().with_name('inputs.py')))
sys.path.insert(0,str(i['R6']))
import r6_cohort as six
r5=six.r5;c=r5.c;need=six.need
core=i['CORE'];radio=i['RADIO'];pin=i['identity']()


def modules(current):
    old=six.modules(True)
    need(old[0][0].name=='mt76.ko' and old[0][1]==r5.CORE and old[2][1]==pin['radio'],'Unexpected predecessor cohort')
    return [(core,pin['core'],*old[0][2:]),*old[1:]] if current else old


def selected(parent,module):
    path=i['ROOT']/'firmware/source-lock.json'
    need(not parent and module is None and i['sha'](path)==pin['lock'] and
         i['get'](path)['checked_npu_pair']==dict(code=pin['code'],data=pin['data']),'Wrong frozen TX7 lock')
    return modules(True),pin['lock'],i['get'](path)


def published():
    code,data=[(i['PUB']/n).read_bytes() for n in ('CODE-copied.bin','DATA-published.bin')]
    need(sha256(code).hexdigest()==pin['code'] and sha256(data).hexdigest()==pin['published_data'],'Loader output changed')
    return code,data


def run(out):
    import json
    import tempfile
    reference=i['AREA']/'hold-a/proof/result.json';prev=i['get'](i['R6']/'PENDING.json')
    need(i['sha'](reference)==prev['constructor'] and c._dma.Peer.__init__.__globals__['cold'].PAIR==i['LOGICAL'],
         'Wrong r6 reference or symbol-file namespace')
    need((i['LOGICAL']/'manifest.json').read_bytes()==(i['RAW']/'manifest.json').read_bytes(),'Different frozen logical pair')
    regs=[];original=c.Host.external
    def external(self,n,args):
        if n=='devm_request_threaded_irq':
            a=[self.u.reg_read(x) for x in c.l.A[:7]]
            if a[1] in (70,71):regs.append(a)
        return original(self,n,args)
    def inspect(h,w,wire):
        need(wire.pos==301 and [v[1] for v in regs]==[70,71] and all(v[0]==c.EP and
             (v[2],v[3],v[4],v[6])==(h.sym['mt76_npu_irq_handler'][0],0,0x280000,c.MT+13416+(19+k)*128)
             for k,v in enumerate(regs)),'Did not observe actual NPU IRQ registration')
        h.registered_rx=[(v[1],v[2],v[6]) for v in regs]
        raw,_=published();rv=wire.peer.h.cpu
        need(bytes(rv.mem_read(0x8400f5fe,4))==raw[0xf5fe:0xf602] and bytes(rv.mem_read(0x8405402c,16))==raw[0x5402c:0x5403c],
             'Missing live TX7 hook or executable section')
        hashes={}
        with tempfile.TemporaryDirectory() as tmp:
            elfs,exports,_=c._dma.make(Path(tmp),modules(True))
            with elfs[0].open('rb') as fd:
                e=c.l.ELFFile(fd);sy=e.get_section_by_name('.symtab')
                for n in ('mt76_npu_tx_kick','mt76_dma_kick_queue','mt76_npu_disable_irqs','mt76_npu_irq_handler','mt76_dma_tx_queue_skb',
                          'mt76_txq_send_burst','mt76_npu_rx_poll'):
                    sym,=sy.get_symbol_by_name(n);pc=sym['st_value'];sec=e.get_section(sym['st_shndx'])
                    offset=pc-sec['sh_addr'];body=sec.data()[offset:offset+sym['st_size']]
                    need(h.sym[n][0]==pc and body and bytes(h.u.mem_read(pc,len(body)))==body,'Different linked core body: '+n)
                    hashes[n]=dict(entry=pc,bytes=len(body),sha256=sha256(body).hexdigest())
            h.reset_services={n:exports[n] for n in ('mutex_lock','mutex_unlock')}
        return dict(**pin,core_functions=hashes,registrations=h.registered_rx,mutex_services=h.reset_services,
                    raw_reset=True,prefix_injected=False,post_load_elf_injected=False)
    check=partial(r5.compare_result,reference=reference,reference_hash=prev['constructor'],old_lock=prev['source_lock'],
          new_lock=pin['lock'],radio=pin['radio'],core=pin['core'],select_modules=modules,extra=inspect,
          manifests=(i['get'](reference)['manifest'],pin['pair']))
    with ExitStack() as stack:
        for obj,name,value in ((c.st,'selected',selected),(c._dma,'PAIR',i['PAIR']),(c._dma,'MANIFEST',pin['pair']),
                               (c._dma,'published',published),(c.Host,'external',external)):
            stack.enter_context(patch.object(obj,name,value))
        r5.live.run(out,check)


if __name__=='__main__':run(Path(sys.argv[1]).resolve())
