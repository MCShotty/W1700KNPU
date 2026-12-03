"""Run the production ARM control client against Linux-published RV32 RAM, starting at reset."""
import argparse
from contextlib import ExitStack
import ctypes as ct
from functools import partial
import gc
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import inflight as i
import native_mailbox as raw
from test_firmware_mailbox_dispatch import MBOX

g,l,hc=i.g,i.l,i.hc
need=g.need
ROOT=g.ROOT
WORK=g.S/'dec03-tx5-cold-inflight'
PAIR=g.j.PAIR
MANIFEST='caad0d2da0fda7a85d1faa19c6f497fab2da8a6e29fe78f9afbc8bcb9a212f37'
LOADER='eee473ceff563e48f4f6ce37b578b6cfa544bfb857ab91f353f48c07c0fb3788'
PUB=WORK/'loader-c/tx5-loader'
START='39e2fe1bf77ac65114790199702bc8a049d5b8265f6b38fc3714ccfccfba7252'
sha=lambda b:hashlib.sha256(b).hexdigest()


class Bus:
    def __init__(self,plan,blob,lib,stack,lock_pin=i.LOCK):
        self.plan,self.lib,self.stack=plan,lib,stack
        lock=json.loads(g.j.checked(ROOT/'firmware/source-lock.json',lock_pin))
        loader=json.loads(g.j.checked(PUB/'result.json',LOADER))
        start=json.loads(g.j.checked(PUB.parent/'tx5-startup/result.json',START))
        need(loader['passed'] and start['passed'] and not start['post_load_elf_injection'] and
             start['parked']==[1]*8 and len(loader['cases'])==60 and len(loader['rejected_mutants'])==8 and
             MANIFEST in loader['inputs'].values() and
             'e3b8356f852e232a3384d043a0ddca41c66631431a15a0770beff0561a6d5211' in loader['inputs'].values(),
             'Unbound tx5 publication')
        mf=json.loads(g.j.checked(PAIR/'manifest.json',MANIFEST))
        code,data=[g.j.checked(PUB/'nominal'/n,loader['publication_output'][n]) for n in ('CODE-copied.bin','DATA-published.bin')]
        need(code==g.j.checked(PAIR/'CODE.bin',lock['checked_npu_pair']['code']) and
             g.j.checked(PAIR/'DATA.bin',lock['checked_npu_pair']['data'])!=data and
             all(sha((ROOT/p).read_bytes())==v for p,v in mf['inputs'].items()),'Wrong selected build/source cohort')
        p=g.words(plan);h,_,files,manifest=g.j.raw.load(PAIR,factory=partial(raw.CloseGuest,request=p[50]),published=(code,data))
        h.syms=g.j.raw.image.symbols(files['rro-wire']);h.broker=h.syms['npu_emulation_rro_session_state']
        h.allow(manifest);h.bound_pages=set()
        need(p[40:52]==g.words(data[0x6300:0x6330]) and p[52:54]==(0x20000000,0x100000),'Wrong native plan')
        for dma,n in zip(p[10:40:2],p[11:40:2]):raw.map_span(h,dma,n,prefix=True)
        self.h=h;self.u=h.cpu;self.packet=h.request_alias;self.broker=h.broker
        h.hart=0;h.cpu.context_restore(h.fresh)
        need(h.reset()==0x8400420a and bytes(h.cpu.mem_read(g.BOOT+32,48))==data[0x6300:0x6330] and
             not any(h.cpu.mem_read(h.broker,30588)),'Raw reset did not start with an empty RRO broker')
        version=h.message([0x30,10,0])
        need(version['flags']==7 and version['words'][2]==0x457,'Wrong boot firmware version')
        self.frames=iter(g.frames(blob));self.regions={};self.pre=[]
        self.refs=iter(map(json.loads,g.j.checked(g.COLD/'full-raw-a/profile-0/caller-rpc.jsonl',i.fw.TRACE).splitlines()))
        self.records=[];self.setup=None;self.parked=None;self.calls=self.retirements=0;self.watching=False

    def wire(self,wire):
        h=self.h;cpu=h.cpu;w=g.words(wire);arm=self.arm
        # The producer sequence is the doorbell. IRQ 8 selects the original mailbox ISR.
        seq=arm.regs[hc.SERIAL]+1
        need(arm.regs[hc.FLAGS]==1 and arm.regs[hc.LENGTH]==len(wire) and arm.regs[hc.ADDR]==h.request_address,
             'Linux register programming disagrees with the published mailbox')
        h.put32(MBOX+0x38,seq)
        if len(wire)==80:
            need(seq<=21 and len(self.pre)==seq-1 and not self.records,'Reordered control prefix')
            if w[1]==0 and w[5]==1:
                self.setup=g.j.raw.composition.boot.setup(h,run_clear=True)
                need(len(self.setup)==6,'Incomplete bootstrap callbacks')
            if w[1]==0 and w[5]==3:
                h.finish_coordinator()
                for hart in range(1,8):h.worker(hart)
                h.on_core0()
            r=h.message(list(w),length=len(wire),flags=arm.regs[hc.FLAGS],address=arm.regs[hc.ADDR])
            # DISCOVER echoes its serial, but does not consume a mutable session ticket.
            expected_serial=0 if seq==1 else seq
            need(r['flags']==7 and h.get32(g.j.SESSION+16)==expected_serial and r['words'][16 if w[1]==0 else 6]==seq,
                 f"Cold {seq}: flags={r['flags']} server={h.get32(g.j.SESSION+16)}")
            if seq==4:
                self.parked=g.j.words(cpu,g.j.STATE+20,8)
                need(self.parked==[1]*8,'Workers did not park')
            self.pre.append(dict(sequence=seq,request=sha(wire),reply=sha(i.fw.pack(*r['words']))))
            if seq==21:print('Real Linux V2/cold prefix complete, 8 parked, empty RRO owner',file=sys.stderr,flush=True)
            return i.fw.pack(*r['words'])
        need(len(self.pre)==21 and self.parked==[1]*8 and h.get32(g.j.SESSION+16)+1==seq==w[5],
             'Uncorrelated ARM/firmware producer')
        f=next(self.frames);ref=next(self.refs)
        serial,op,arg,want,journal,prefill=f
        need(wire==want and (serial,op)==(seq,w[6]) and ref['sequence']==seq,'Wrong MT7996 initializer request')
        if not self.watching:
            need(op==1 and not any(cpu.mem_read(self.broker,30588)),'Attempt to restore a firmware journal')
            self.stack.enter_context(h.watched(self.lib));self.watching=True
        if op==2:
            role,idx,n,_,_,dma,hi=w[19:26]
            need(hi==0 and arg==w[18] and (role,idx) not in self.regions,'Bad live enrollment')
            self.regions[role,idx]=(raw.map_span(h,dma,n),n)
        scope=(0,0,0,0)
        if op==3:
            a,n=self.regions[(1,arg) if arg<128 else (5,0)]
            need(len(prefill)==n and not any(cpu.mem_read(a,n)),'Host did not provide a fresh prefill')
            cpu.mem_write(a,prefill);scope=(g.rpc.BLOCK_TABLE+4*arg if arg<128 else g.rpc.SESSION_TABLE,a,a,n)
        flags,reply,c=h.rro_rpc(wire,scope,address=arm.regs[hc.ADDR])
        counts=[c.table_writes,c.table_reads,c.dma_writes,c.dma_reads]
        need(flags==7 and not c.retire and c.veneer==c.binding==c.ack_reads==c.ack_writes==c.response_writes==c.plic_completions==1 and c.request_reads and c.request_writes and
             counts==ref['memory_counts'] and sha(reply)==ref['reply_sha256'],'Wrong live RRO mailbox or effects')
        g.rpc.reply(wire,reply)
        need(bytes(cpu.mem_read(self.broker+16,216))==self.plan and bytes(cpu.mem_read(self.broker+232,30356))==journal and
             sha(bytes(cpu.mem_read(self.broker,30588)))==ref['broker_sha256'] and h.get32(g.j.SESSION+16)==seq and
             bytes(arm.u.mem_read(hc.JOURNAL,30356))==journal,'ARM and RV32 ownership journals diverged')
        if op==3:need(h.get32(scope[0])==a and bytes(cpu.mem_read(a,n))==prefill,'Wrong published buffer')
        self.records.append(dict(sequence=seq,op=op,counts=counts,broker=ref['broker_sha256'],reply=sha(reply)))
        if seq in (22,26,291) or seq%32==0:print('Live RV32 RRO frame',seq,op,file=sys.stderr,flush=True)
        return reply

    def journal(self):
        return bytes(self.u.mem_read(self.broker+232,30356))

    def close(self,wire,*,changed_boot=False):
        need(not changed_boot and self.watching and g.words(wire)[6]==8,'Unqualified CLOSE')
        self.h.put32(MBOX+0x38,self.arm.regs[hc.SERIAL]+1)
        flags,reply,c=self.h.rro_rpc(wire,address=self.arm.regs[hc.ADDR])
        g.rpc.reply(wire,reply)
        need(flags==7 and c.veneer==c.binding==c.ack_reads==c.ack_writes==c.response_writes==c.plic_completions==c.retire==1
             and not any((c.table_writes,c.table_reads,c.dma_writes,c.dma_reads))
             and g.words(self.journal()[:60])[2]==3,'Wrong live RRO CLOSE')
        self.calls+=1;self.retirements+=c.retire
        return reply

    send=close


def close_cases(arm,peer,through,tmp,audit=None):
    # Fork only at a stopped, single-threaded instruction boundary. Each child
    # inherits the actual booted owner; no saved register or journal image is loaded.
    gc.collect();need(len(list(Path('/proc/self/task').iterdir()))==1,'Multithreaded guest fork boundary')
    before=peer.journal();state=g.words(before[:60]);rows=[]
    for mode in ('normal','reply-lost'):
        path=tmp/(mode+'.json');pid=os.fork()
        if not pid:
            try:
                arm.peer=peer;arm.case=mode
                result=[arm.call('mt76_npu_rro_close',l.MT) for _ in range(2)]
                expected=0 if mode=='normal' else -5
                local=bytes(arm.u.mem_read(hc.JOURNAL,30356));remote=peer.journal()
                a=g.words(local[:60]);b=g.words(remote[:60])
                need(result==[expected]*2 and arm.doorbell==peer.calls==peer.retirements==1 and
                     arm.readbacks==int(mode=='normal') and arm.sequence==through+1 and
                     l.rd(arm.u,l.OWNER+34056)==(through+1 if mode=='normal' else 0),'Wrong Linux CLOSE status/sequence')
                need(a[2:]==b[2:] and a[2:9]==(3,state[3],state[4],state[5]+1,state[6],state[5]+1,1) and
                     not any(a[9:]) and local[60:]==remote[60:]==before[60:] and
                     peer.h.get32(g.j.SESSION+16)==through+1,'A CLOSE released an owner or asserted a drain')
                report=dict(mode=mode,returns=result,deliveries=arm.doorbell,ack_reads=arm.readbacks,
                          firmware_retirement_calls=peer.retirements,wire_sequence=arm.sequence,
                          host=sha(local),firmware=sha(remote),retained_extents=a[3],cpu_joined=a[9],drains=list(a[10:]))
                if audit is not None:report['map_after_close']=audit()
                path.write_text(json.dumps(report))
            except BaseException:
                import traceback;traceback.print_exc();os._exit(1)
            os._exit(0)
        _,status=os.waitpid(pid,0)
        need(os.waitstatus_to_exitcode(status)==0,'Failed CLOSE branch: '+mode)
        need(peer.journal()==before and not peer.calls and arm.case is None,'Child mutated the parent')
        rows.append(json.loads(path.read_bytes()))
    return rows


def observer(work):
    src=Path(__file__).with_name('observe.c');u=ROOT/'.local/npu-reset/python-lib/unicorn';out=work/'observe.so'
    subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(u/'include'),
                    src,u/'lib/libunicorn.so.2','-Wl,-rpath,'+str(u/'lib'),'-o',out],check=True,timeout=90)
    return ct.CDLL(str(out))


def machine(tmp,stack,lock_pin):
    plan,_,_,rows=i.fw.live();blob=g.source_trace()
    pin=json.loads(g.j.checked(i.BUILD/'result.json',i.KRESULT))['builds']['corrected']['ko_sha256']
    lib=observer(tmp);elfs,hooks=l.make(tmp,i.BUILD/'corrected/airoha_npu.ko',pin)
    arm=hc.Host(elfs,hooks,plan);peer=Bus(plan,blob,lib,stack,lock_pin)
    peer.arm=arm;arm.live_wire=peer.wire
    return arm,peer,rows,blob


def run(through):
    need(through==26,'Only the bounded first-publication workload is qualified by this launcher')
    with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
        tmp=Path(tmp);arm,peer,rows,blob=machine(tmp,stack,i.LOCK)
        arm.initialize(rows,blob,through=through)
        before=g.words(peer.journal()[:60])
        need(before[2:7]==((1,3,1,1,0) if through==26 else (2,139,129,129,1)),'Wrong initialized phase')
        peer.h.check_hooks()
        cases=close_cases(arm,peer,through,tmp)
        return dict(lock=i.LOCK,manifest=MANIFEST,loader=LOADER,source_frames=g.CALLPIN,through=through,wire_prefix=peer.pre,close_cases=cases,
                    rro=peer.records,held_counts=list(before[:15]),bootstrap_callbacks=len(peer.setup),parked=peer.parked,
                    inserted_broker_snapshot=False,actual_linux_client=True,actual_rv32_mailbox=True,hardware=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--first-publish',action='store_true',required=True,
                   help='bounded reset-to-first-publication preflight; does not launch a full replay')
    a=p.parse_args()
    print(json.dumps(run(26),sort_keys=True))
