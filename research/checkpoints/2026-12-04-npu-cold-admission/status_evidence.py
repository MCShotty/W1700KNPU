"""Separate native observations, snapshot classifications and unreachable-by-this-protocol claims."""
import argparse
import json
from pathlib import Path
import struct
import sys
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC,UC_HOOK_MEM_WRITE
from unicorn import riscv_const as rv
from cold_views import inputs
from capture_gate import HERE,STAGE,ORDER,owner,get,need,sha
sys.path.insert(0,str(HERE/'workers/03-gate-predicates'))
sys.path.insert(0,str(HERE/'workers/06-irq-causality'))
from transition_classifier import classify
from irq_receipts import audit_receipts

REG=[getattr(rv,f'UC_RISCV_REG_X{i}') for i in range(32)]
SCR=0x44000000;STOP=0x44200000;STACK=0x44300000;CODE=0x84000000


def poll(pair,pc,state,hart):
    b=state['barrier'];values=[*(b[k] for k in ORDER),*b['parked'],*b['ready'],*b['drained']]
    blob=struct.pack('<26I',*values);u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);code=pair[0]
    u.mem_map(CODE,(len(code)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC);u.mem_write(CODE,code)
    rw=UC_PROT_READ|UC_PROT_WRITE
    u.mem_map(SCR,4096,rw);u.mem_write(SCR,blob);u.mem_map(STACK,4096,rw);u.mem_map(STOP,4096,UC_PROT_READ|UC_PROT_EXEC)
    args=(SCR,hart,SCR+0x100)
    for i,v in [(1,STOP),(2,STACK+0xf00),*enumerate(args,10)]:u.reg_write(REG[i],v)
    stores=[]
    def observe(_,op,addr,n,v,ctx):
        need(n==4 and addr in (SCR+20+4*hart,SCR+0x100),'Unapproved control write in isolated poll')
        stores.append((addr-SCR,v&0xffffffff))
    u.hook_add(UC_HOOK_MEM_WRITE,observe,begin=SCR,end=SCR+4095)
    u.emu_start(pc,STOP,count=400);action=u.reg_read(REG[10]);after=list(struct.unpack('<26I',u.mem_read(SCR,104)))
    expected=values.copy();expected[5+hart]=b['request']
    need(u.reg_read(rv.UC_RISCV_REG_PC)==STOP and stores==[(0x100,b['request']),(20+4*hart,b['request'])] and
         after==expected and action==0,'Native poll did not take the observed unreleased/park path')
    return dict(hart=hart,action=action,epoch=b['request'],retired_stores=stores)


def snapshot(s):
    return dict(barrier=s['barrier'],admission=s['admission'],bootstrap=s['bootstrap'],native=s['worker'])


def status(a):
    g=get(HERE/'GATE_OWNER.json');old=get(STAGE/'OWNER_STAGE.json');h=get(HERE/'HOST_WINDOW.json')
    need(g['stage_capture']==sha(STAGE/'OWNER_STAGE.json') and g['wire']==old['wire_sha256'] and
         g['matched']==old['matched_replies']==339 and g['source_lock']==h['source_lock'],'Incorrect owner scope')
    points={}
    for n,p in g['anchors'].items():
        points[n]={}
        for phase in ('before','after'):
            s=p[phase];z=classify(snapshot(s))
            points[n][phase]={k:z[k] for k in ('poll','native')}
            points[n][phase].update(gate=z['gate']['phase'],reclaimable=z['barrier']['reclaimable_words'],
                                    open_checks=z['admission']['open_checks'])
    final=g['terminal'];stage=classify(snapshot(final))
    need(final['worker']=={k:old['terminal']['cells'][k] for k in final['worker']} and
         final['barrier']['ready']+final['barrier']['drained']==old['drain'],'Actual independent sampled anchors differ')
    pairs=inputs(a.cache);actual=[[poll(p,g['pcs']['npu_barrier_poll'],final,j) for j in range(8)] for p in pairs]
    need(actual[0]==actual[1] and all(classify(snapshot(final),hart=i)['poll']['action']=='PARK' for i in range(8)),
         'Classification disagrees with the selected native function')
    return dict(same_full_wire=339,gate_owner=sha(HERE/'GATE_OWNER.json'),separate_host=sha(HERE/'HOST_WINDOW.json'),
                boundaries=points,terminal=stage,isolated_terminal_polls=actual[0],hardware=False,
                limit='Native polls use a scratch copy of the original 339-exchange terminal barrier words. They do not schedule the stored owner or request a release.')


def irq(a):
    j=HERE.with_name('2026-12-04-tx7-joint-irq');p=HERE.with_name('2026-12-04-primary-rx-workers')
    files={'route':j/'IRQ_ROUTE.json','joint':j/'JOINT.json','primary':p/'PRIMARY_ORDER.json'}
    check=audit_receipts(**{k:get(f) for k,f in files.items()});need(not check['unsupplied_receipts'] and not check['device_edge_established'],
                                                                      'Unexpected IRQ declaration')
    return dict(receipts={k:sha(f) for k,f in files.items()},audit=check)


def ownership(a):
    sys.path.insert(0,str(HERE/'workers/05-hostadpt-producer'))
    from hostadpt_report import RINGS,GATE,SOC,valid_geometry
    host=get(HERE/'HOST_WINDOW.json');geom=get(HERE/'GEOMETRY.json');rows=host['snapshots']['hardware.before']['offsets']
    actual=geom['trials']['observed-r7-host-writes'];request=dict(zip(('base','bytes'),actual['mailbox'],strict=True))
    mapped={0x1ec0d000+int(k,16):v for k,v in rows.items()};owners={r['name']:r for r in host['host_rows']}
    need(geom['host_window']==sha(HERE/'HOST_WINDOW.json') and valid_geometry(mapped,request) and actual['native_valid']==1 and
         [mapped[key] for key in GATE]==actual['words'],'Worker/native validator differs')
    out={}
    for (name,reg,n,stride),who in zip(RINGS,('tx0','tx1','npu-rx0','npu-rx1'),strict=True):
        q=owners[who];events=[r for r in host['events'] if r['op']=='write' and 0x1ec0d000+r['offset']==SOC+reg]
        row,=events;need((q['dma'],q['n'],q['stride'])==(row['value'],n,stride) and row['to_device'] and
                        row['caller']=='mt76_dma_sync_idx+0x80','Queue owner and actual forwarded base differ')
        out[name]=dict(cpu_queue=q['q'],host_dma=q['dma'],bytes=n*stride,regmap_offset=reg,rv_register=SOC+reg,
                       after_wire=row['after_wire'],arm_return=row['arm_return'])
    return dict(r7=out,host_window=sha(HERE/'HOST_WINDOW.json'),geometry=sha(HERE/'GEOMETRY.json'),
                r7_valid_geometry=True,retail_tx1_count=get(HERE/'RETAIL_RINGS.json')['slices']['tx']['count'],
                comparison='Register writes belong to the 301-wire host run; geometry was executed separately on the recorded words.',
                hardware=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('mode',choices=('status','irq','ownership'));p.add_argument('--cache');p.add_argument('--write',action='store_true')
    a=p.parse_args();r={'status':status,'irq':irq,'ownership':ownership}[a.mode](a);s=json.dumps(r,sort_keys=True,indent=2)+'\n';f=HERE/(a.mode.upper()+'.json')
    if a.write:f.write_text(s)
    else:need(f.read_bytes()==s.encode(),'Different ownership/status evidence')
    print(a.mode,'verified')
