"""Read-only observation on the original reset-born selected owner, not a gate activation test."""
import argparse
from collections import Counter
from pathlib import Path
import json
import struct
import sys
from unittest.mock import patch
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ

HERE=Path(__file__).resolve().parent
STAGE=HERE.with_name('2026-12-04-npu-stage-consumer');sys.path.insert(0,str(STAGE))
import capture_stage as stage
from capture_stage import owner,get,sha,need

PIN='4f5e632c9cb981f7efd8024c36103f044034e6ae3830282b5370331f34b9d65e'
POINTS=(1,10,300,301,304,305,312,314,337,338,339)
BASE=0x1ec0d000
MMIO={0x30,0x34,0x38,0xa0,0xa4,0xa8,0xb0,0xb4,0xb8,0x180,0x184,0x188,0x18c,0x190,0x194,0x198,0x19c}
FIELDS={'barrier':'npu_emulation_barrier_state','admission':'npu_emulation_admission_state',
        'session':'npu_emulation_control_v2_state','bootstrap':'npu_emulation_bootstrap_state','setup':'npu_emulation_cold_setup_state'}
ENTRIES=('w1700k_cold_ring_gate','bound','same','valid','sample','publish','npu_barrier_poll',
         'npu_barrier_prepare','npu_barrier_release','npu_barrier_arm','npu_admission_idle','npu_admission_open')
CACHES={'tx0':0x4718,'tx1':0x4714,'rx0':0x4710,'rx1':0x470c,'count0':0x4728,'count1':0x4724}
ORDER=('request','released','armed','prepared','fault')


def symbols():
    raw=owner.I['RAW'];p=raw/'cold-ring-gate.elf';m=get(raw/'manifest.json')
    need(sha(p)==m['components']['cold-rings']['sha256']==PIN,'Different selected ring-gate ELF')
    with p.open('rb') as f:
        elf=ELFFile(f);t=elf.get_section_by_name('.symtab');gate=elf.get_section_index('.cold_ring')
        def addr(n):
            found=t.get_symbol_by_name(n)
            row,=([x for x in found if x['st_shndx']==gate] if n in ('bound','same','valid','sample','publish') else found)
            return row['st_value']
        fields={k:addr(n) for k,n in FIELDS.items()};pcs={n:addr(n) for n in ENTRIES}
    need([fields[n] for n in ('barrier','admission','session','bootstrap','setup')]==
         [0x3e906000,0x3e906100,0x3e906380,0x3e906200,0x8404688c] and pcs['w1700k_cold_ring_gate']==0x84047000,'Unexpected linked state')
    return fields,dict(pcs,wrapper=0x8400e330,gate_call=0x8400e37a,gate_return=0x8400e37e,start_store=0x8400e38a)


def words(vm,address,n):
    return list(struct.unpack('<'+'I'*n,vm.mem_read(address,4*n)))


def sample(vm,fields):
    b=words(vm,fields['barrier'],26);a=words(vm,fields['admission'],11);v=words(vm,fields['session'],5)
    c=words(vm,fields['setup'],14);boot=words(vm,fields['bootstrap'],5)
    u=lambda off,n:int.from_bytes(vm.mem_read(0x3e900000+off,n),'little')
    d=dict(barrier={**dict(zip(ORDER,b[:5],strict=True)),'parked':b[5:13],'ready':b[13:21],'drained':b[21:26]},
           admission=dict(closed=a[0],active=a[1],fault=a[2],deferred=a[5:11]),
           bootstrap=dict(zip(('magic','failed','step','inflight','retained_mask'),boot,strict=True)),
           setup=dict(failed=c[0],inflight=c[1],completed=c[2],endpoint_base=c[12],endpoint_bytes=c[13]),
           session=dict(boot_nonzero=any(v[:2]),nonce_nonzero=any(v[2:4]),setup_boot_match=c[4:6]==v[:2],
                        setup_nonce_match=c[6:8]==v[2:4],admission_nonce_match=a[3:5]==v[2:4]),
           cache={k:u(off,4) for k,off in CACHES.items()},
           worker=dict(start=u(0x4708,4),feature=u(0x472c,1),mode=u(0x46f8,1),service=u(0x46f0,4)))
    return d,dict(control=v[4],setup=c[3])


def inner():
    fields,pcs=symbols();code=(owner.I['RAW']/'CODE.bin').read_bytes()
    initial=get(stage.INGRESS/'OWNER.json');base=0x84000000
    need(sha(owner.I['RAW']/'CODE.bin')==initial['pin']['code'],'Wrong selected raw CODE')
    hits=Counter();bus=Counter();anchors={};changes=[];refs=[];hooks=[];last=None;matched=0
    peer=owner.c._dma.Peer;original=peer.wire
    def attach(vm):
        for label,pc in pcs.items():
            need(bytes(vm.mem_read(pc,4))==code[pc-base:pc-base+4],'Different loaded instruction '+label)
            def on_pc(u,at,n,_,label=label):hits[label]+=1
            hooks.append(vm.hook_add(UC_HOOK_CODE,on_pc,begin=pc,end=pc))
        def on_mmio(u,op,a,n,value,_):
            if a-BASE in MMIO:
                # A pre-read hook does not return the device value. Do not issue an extra MMIO read.
                bus[(a-BASE,n,'read' if op==UC_MEM_READ else 'write')]+=1
        hooks.append(vm.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,on_mmio,begin=BASE+0x30,end=BASE+0x19f))
    def watch(self,serial,request):
        nonlocal matched,last
        vm=self.h.cpu
        if not refs:refs.append(vm);attach(vm)
        need(refs[0] is vm and serial==matched+1,'Different common owner')
        before,bseq=sample(vm,fields)
        if last is not None and before!=last:changes.append(dict(at=f'{serial}.before',observed=before))
        out=original(self,serial,request)
        after,aseq=sample(vm,fields)
        if after!=before:changes.append(dict(at=f'{serial}.after',observed=after))
        if serial in POINTS:
            anchors[str(serial)]=dict(before=before,after=after,seq_before=bseq,seq_after=aseq)
            print('POINT '+json.dumps(dict(gate_anchor=serial,sample=anchors[str(serial)],entries=dict(hits))),flush=True)
        matched+=1;last=after
        return out
    with patch.object(peer,'wire',watch):verified=stage.inner()
    expected=get(STAGE/'OWNER_STAGE.json')
    need(verified['layout']==stage.CELLS,'Unexpected stage layout')
    # The predecessor emits tuples for its in-memory layout and arrays in its JSON receipt.
    projected=json.loads(json.dumps(verified))
    need(projected==expected and matched==339,'Original stage/wire mismatch: '+
         str([k for k in projected.keys()|expected.keys() if projected.get(k)!=expected.get(k)]))
    terminal,tseq=sample(refs[0],fields)
    # The bounded RRO runner suspends and rebinds Python hooks. Its recycled handles
    # belong to that runner; the dedicated child process owns their final teardown.
    return dict(schema='selected-cold-gate-owner/v1',gate_elf=PIN,code=initial['pin']['code'],wire=initial['wire339'],
                stage_capture=sha(STAGE/'OWNER_STAGE.json'),source_lock=initial['pin']['lock'],matched=matched,
                fields=fields,pcs=pcs,anchors=anchors,changes=changes,terminal=terminal,terminal_sequences=tseq,
                observed_pc_entries={n:hits[n] for n in pcs},
                observed_adapter_accesses=[dict(offset=hex(off),width=n,op=k,count=v) for (off,n,k),v in sorted(bus.items())],
                window='before first wire callback through terminal sampling; excludes pre-wire execution and Python instruction/MMIO hooks during isolated accelerated RRO slices',
                physical=False,observer_mmio_reads=False,observer_guest_writes=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--inner',action='store_true');p.add_argument('--write',action='store_true');a=p.parse_args()
    if a.inner:print('RESULT '+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        # Only select this child script; preserve the predecessor's read-only cgroup, mounts and wire fixture.
        with patch.object(stage,'__file__',__file__):out=stage.run()
        blob=json.dumps(out,sort_keys=True,indent=2)+'\n';f=HERE/'GATE_OWNER.json'
        if a.write:f.write_text(blob)
        else:need(blob.encode()==f.read_bytes(),'Gate owner capture differs')
        print(out['matched'],out['terminal']['barrier'],out['observed_pc_entries'])
