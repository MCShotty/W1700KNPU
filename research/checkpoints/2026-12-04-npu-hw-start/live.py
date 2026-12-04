"""Branch only from the actual LIVE constructor, never from a saved journal."""
import gc
import ctypes as C
import hashlib
import json
import mmap
import os
from pathlib import Path
import runpy
import sys
import time
import traceback
import struct
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
PRE=HERE.parent/'2026-12-04-rro-constructor'
sys.path.insert(0,str(PRE))
import constructor as c
import bus

WIRE='113006dda7d747966e4903dbb1032245c9c9650e7ef62c7220f162da9ca07545'
RESULT='eb9b181578dcb91e9bf5f701135079a48fb8876c0985ea1e658708c3015d5437'
JOURNAL='4de3747c2dfafdea6efd095ff27c90e520993f7d5846baf9d1929ee3076aaf63'


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def private_mapping(fd,length):
    c.need(fd==-1 and length>0,'DMA backing must be anonymous')
    # Both emulator engines still receive the SAME pointer in a process. Host
    # fork must isolate writes between runs, including device-visible pages.
    return mmap.mmap(fd,length,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS)


def provision_capture(h,out):
    """Run the selected platform probe's second devm allocation on its seeded provider."""
    from bus import DMA_DEV
    u=h.u;pc=h.sym['airoha_npu_probe'][0];old=u.context_save();fn=h.external
    memory=0x42700000;addr=memory+64;slot=c.P+1296
    ops=struct.unpack('<6I',u.mem_read(pc+0x50,24))
    c.need(ops[:3]==(0xaa1303e0,0x52819802,0xd2812201) and ops[3]>>26==0x25 and
           ops[4:]==(0xf9028b80,0xb40038c0) and c.rd(u,slot,8)==0 and c.rd(u,c.P,8)==DMA_DEV and
           not any(a<=memory<=z for a,z,_ in u.mem_regions()),'Changed managed capture allocation ABI')
    calls=[]
    def allocate(name,args):
        c.need(name=='devm_kmalloc' and not calls and tuple(u.reg_read(r) for r in c.l.A[:3])==(DMA_DEV,2320,3264)
               and u.reg_read(c.l.A[30])==pc+0x60,'Unexpected managed capture service')
        # kmalloc (not kzalloc): do not provide an already matching snapshot.
        u.mem_map(memory,4096,3);u.mem_write(memory,b'\xa5'*4096);calls.append(addr)
        u.reg_write(c.l.A[0],addr);u.reg_write(c.l.PC,u.reg_read(c.l.A[30]));return True
    before=bytes(u.mem_read(c.P,1472));h.external=allocate
    try:
        u.reg_write(c.l.A[19],DMA_DEV);u.reg_write(c.l.A[28],c.P)
        u.emu_start(pc+0x50,pc+0x68,count=40)
        c.need(u.reg_read(c.l.PC)==pc+0x68 and calls==[addr] and c.rd(u,slot,8)==addr and
               bytes(u.mem_read(c.P,1472))==before[:1296]+struct.pack('<Q',addr)+before[1304:],
               'The native allocation did not publish exactly one provider pointer')
    finally:h.external=fn;u.context_restore(old)
    (out/'platform-capture.json').write_text(json.dumps(dict(bytes=2320,flags=3264,field=1296,managed=True,
        partial_platform_probe=True,before_pci=True,initial_bytes_sha256=hashlib.sha256(b'\xa5'*2320).hexdigest()))+'\n')


def exercise(h,w,wire,out,expected_result=RESULT):
    u,rv=h.u,h.obs.cpu; mem=wire.peer.h
    c.need(digest(out/'wire.json')==WIRE and digest(out/'result.json')==expected_result and
           c.journal(h)[0]==JOURNAL and wire.pos==301,'Wrong live prefix')
    mem.run=type(mem).run.__get__(mem,type(mem))
    gc.collect();c.need(len(list(Path('/proc/self/task').iterdir()))==1,'Unsafe multithreaded fork')
    requests=out.parent/'trials';p,cpu,dma=w.mem.allocs[0],w.tx[0][0],w.tx[0][1]
    def fingerprint():
        acc=hashlib.sha256()
        for row in w.mem.allocs:
            va,addr,n=row['cpu'],c.g.alias(row['dma']),row['size']
            a=bytes(u.mem_read(va,n));b=bytes(rv.mem_read(addr,n));c.need(a==b,'DMA aliases diverged')
            acc.update(a)
        acc.update(u.mem_read(c.MT,65536));acc.update(u.mem_read(c.P,4096));acc.update(u.mem_read(c.LIFE,4096))
        return (acc.hexdigest(),c.journal(h)[0],u.reg_read(c.l.PC),rv.reg_read(wire.peer.rvpc),wire.pos)
    pristine=fingerprint()
    def child(fn):
        sys.stdout.flush();pid=os.fork()
        if not pid:
            try:fn();sys.stdout.flush();os._exit(0)
            except BaseException:
                traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
        _,status=os.waitpid(pid,0)
        c.need(fingerprint()==pristine,'A child changed the original constructed owner')
        return os.waitstatus_to_exitcode(status)
    def check_cow():
        a=c.g.alias(dma);before=bytes(u.mem_read(cpu,4))
        mark=bytes(x^0xff for x in before);u.mem_write(cpu,mark)
        c.need(bytes(rv.mem_read(a,4))==mark,'Private process lost live two-CPU alias')
        rv.mem_write(a,mark[::-1]);c.need(bytes(u.mem_read(cpu,4))==mark[::-1],'RV-to-ARM mapping not shared')
    c.need(child(check_cow)==0,'Copy-on-write preflight failed')
    (out/'live.json').write_text(json.dumps(dict(prefix=WIRE,result=expected_result,journal=JOURNAL,fingerprint=pristine,
         copy_on_write=True,single_thread=True))+'\n')
    print('Constructed owner ready for bounded hardware-start trials',flush=True)
    single=(out.parent/'budget.json').is_file()
    for number in range(1,2 if single else 13):
        ready=requests/f'{number:02d}.json';until=time.monotonic()+240
        while not ready.exists():
            if (requests/'finish').exists() or time.monotonic()>until:return
            time.sleep(.5)
        pins=json.loads(ready.read_bytes());case=out/f'trial-{number:02d}';case.mkdir()
        c.need(set(pins)=={'stages.py','radio.o','layout.json','profile.json'},'Unexpected trial inputs')
        trial=requests/f'{number:02d}'
        c.need(all(len(pin)==64 and digest(trial/name)==pin for name,pin in pins.items()),'Trial input changed')
        def invoke():
            wire.path=case/'wire.json'
            wire.path.write_text(json.dumps(wire.rows)+'\n')
            runpy.run_path(str(trial/'stages.py'))['exercise'](h,w,wire,case,trial)
        status=child(invoke)
        (case/'status.json').write_text(json.dumps(dict(status=status,inputs=pins,parent_unchanged=True,
            prefix=WIRE,journal=JOURNAL))+'\n')
        print('Hardware-start trial',number,'finished:',status,flush=True)


def run(out,after=exercise):
    follow=ModuleType('after_live');follow.exercise=after
    share=bus.Memory.share;lib=c.library;backing={}
    def record(mem,va,dma,size,**kw):
        share(mem,va,dma,size,**kw)
        backing[c.g.alias(dma)]=(C.addressof(C.c_char.from_buffer(mem.maps[-1])),size)
    def combined(path):
        from observe import Scope
        full=lib(path);direct=C.CDLL(str(out.parent/'publication.so'))
        direct.watch_publication.argtypes=[C.c_void_p,C.POINTER(Scope),C.c_uint32,C.c_uint32,C.c_void_p,C.c_size_t]
        direct.watch_publication.restype=C.c_int
        def run(cpu,state,pc,ra):
            s=state._obj
            if not s.bytes or s.reset_delta_plus_one:return full.watch_run(cpu,state,pc,ra)
            ptr,size=backing[s.base];c.need(size==s.bytes,'Wrong shared publication window')
            return direct.watch_publication(cpu,state,pc,ra,ptr,size)
        return SimpleNamespace(watch_run=run)
    execute=c.Host.execute
    def pre_pci(self):
        provision_capture(self,out);return execute(self)
    with patch.dict(sys.modules,{'after_live':follow}),patch.object(bus,'mmap',SimpleNamespace(mmap=private_mapping)),\
            patch.object(bus.Memory,'share',record),patch.object(c,'library',combined),patch.object(c.Host,'execute',pre_pci):
        c.run(out)


if __name__=='__main__':run(Path(sys.argv[1]).resolve())
