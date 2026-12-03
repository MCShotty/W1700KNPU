"""Bind the differential radio traces, joined PCI replay and independent NPU caller."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

from cohorts import EVIDENCE, HERE, PRE, ROOT, digest, need
from compare_proof import checked_comparison
from compare_runs import comparison_sources

AREA=ROOT/'.local/maintenance-disk-20261204/radio-start-compare'
LAST=AREA.parent/'radio-ready-unwind'


def sha(p):
    return digest(p.read_bytes())


def source(path,prior,stage=False):
    base=LAST/prior['runs']['chain']['label']
    need(sha(base/'inputs.json')==prior['frozen_manifest'],'Wrong preceding sources')
    expected=json.loads((base/'inputs.json').read_bytes())
    new=[HERE/'paired.py',HERE/'launch_pair.py',PRE/'EVIDENCE.json']
    if stage:new.append(HERE/'staging.py')
    for f in new:
        expected[str(f.relative_to(ROOT))]=sha(f)
    pins=json.loads((path/'inputs.json').read_bytes())
    need(pins==expected and all(sha(path/'inputs'/pin)==sha(ROOT/n)==pin for n,pin in pins.items()),
         'Frozen or current sources differ for '+path.name)
    return sha(path/'inputs.json')


def capacity(initial,tx,rro):
    sys.path[:0]=[str(ROOT/'tests/npu'),str(ROOT/'tools')]
    try:
        from verify_coherent_budget import first_fit,order_pages
    finally:del sys.path[:2]
    bitmap=0;cap=4096;size=4096
    for a,n,dma in ([(x['pages'],x['size'],x['dma']) for x in initial]+
                    [(order_pages(n,size),n,d) for _,d,n in tx+rro]):
        idx,mask=first_fit(bitmap,cap,a)
        need(order_pages(n,size)==a and dma==0x83000000+idx*size,'Coherent model does not reproduce native addresses')
        bitmap|=mask
    actual=bitmap.bit_count()
    # V3 remaining geometry: 127 elements, eight MSDU pages, then one session extent.
    for n in [65536]*135+[8192]:
        _,mask=first_fit(bitmap,cap,order_pages(n,size));bitmap|=mask
    return dict(page_bytes=size,pool_pages=cap,observed_pages=actual,remaining_extents_projected=136,
                projected_total_pages=bitmap.bit_count(),projected_high_water_pages=bitmap.bit_length(),
                remaining_extents_allocated=False)


def npu_run(path,prior,joined):
    manifest=source(path,prior,True);p=path/'proof';s=json.loads((p/'result.json').read_bytes())
    wire=json.loads((p/'wire.json').read_bytes())
    need(s['mode']=='native-reset' and s['independent_npu_caller'] and s['lock']==prior['source_lock']
         and s['radio_entry_unadvanced'] and s['radio_commands']==0 and not s['hardware'] and not s['physical_drain']
         and all(s['prefix'][k]==joined['verified'][k] for k in ('coherent_reserved_pages','entries_bytes',
                 'provider_queue_bytes','posted_sha256','posted','mailboxes','checked_event_dma','event_serial')) and
         s['prefix']['posted_pages']==7670 and
         s['parked']==[1]*8 and s['wire_count']==len(wire) and
         digest((json.dumps(wire[:23])+'\n').encode())==prior['runs']['chain']['wire'], 'Wrong isolated NPU origin')
    tx=s['tx'];rro=s['rro']
    operations=[];enrolled=[];rro_slots=[]
    for i,(serial,raw,flags,reply) in enumerate(wire[23:],24):
        msg=bytes.fromhex(raw);ans=bytes.fromhex(reply)
        need(i==serial and flags==7 and len(msg)==len(ans),'Broken mailbox sequence')
        a=struct.unpack('<'+'I'*(len(msg)//4),msg);b=struct.unpack('<'+'I'*(len(ans)//4),ans)
        if len(msg)==80 and a[1]==0:
            need(a[5]==3 and b[11]==255,'Unqualified firmware STATUS')
        elif len(msg)==80 and a[1]==1:
            need(b==a[:2]+(0x3252434e,)+a[3:] and a[12]==0x10a+len(enrolled),'Wrong TX binding reply')
            enrolled.append(a[13])
        else:
            need(len(msg)==256 and a[1:5]==(2,0x3151524e,1,256) and b==a[:2]+(0x3152524e,)+a[3:]
                 and a[7]==0, 'Wrong RRO request or reply')
            if a[6]==1:
                spans=list(zip(a[18:48:2],a[19:48:2],strict=True))
                expected=[(x['dma'],x['size']) for x in joined['allocations'] if x['role']=='mailbox']
                expected.extend((dma,n) for _,dma,n in tx)
                expected.append((s['prefix']['checked_event_dma'],8192))
                need(len(expected)==15 and spans==expected and a[17]==0 and a[60:62]==(0x20000000,0x100000),
                     'RRO OPEN did not use the actual mailbox/TX/event spans or primary BAR')
            elif a[6]==2:
                slot=len(rro_slots);need(slot<3,'Too many RRO extents')
                va,dma,size=rro[slot]
                role,index=((0,0),(0,1),(1,0))[slot]
                need(a[18:26]==(slot,role,index,size,va,0,dma,0),'Enrolled extent differs from allocated backing')
                rro_slots.append(slot)
            elif a[6]==3:
                need(rro_slots==[0,1,2] and a[18:25]==(0,1,0,0,rro[2][1],0,0),
                     'Published ordinal or DMA address differs from the actual first element')
            operations.append((a[5],a[6]))
    need(enrolled==[d for _,d,_ in tx] and [n for _,_,n in tx]==[131072]*2+[262144]*4 and
         [n for _,_,n in rro]==[65536]*3 and [k for _,k in operations]==[1,2,2,2,3] and
         [seq for seq,_ in operations]==list(range(operations[0][0],operations[0][0]+5)), 'Wrong NPU enrollment')
    for i,(_,dma,n) in enumerate(tx+rro):
        need(dma%4096==0 and not any(dma<other+size and other<dma+n for _,other,size in (tx+rro)[:i]),
             'Overlapping staged backing')
    names=[c['name'] for c in s['calls']]
    need(names==['mt7996_npu_prepare_tx_buffers']*2+['mt76_npu_rro_open']+['mt76_npu_rro_alloc']*3+['mt76_npu_rro_publish']
         and [c['rc'] for c in s['calls']]==[0,-16,0,0,0,0,0] and s['calls'][1]['first']==s['calls'][1]['after']
         and s['host_journal']==s['firmware_journal'] and s['host_journal_header'][1:5]==[0,1,3,1]
         and not any(s['host_journal_header'][6:]) and s['element_effects']==dict(
             table_store=1,table_read=2,clear=16384,sign=8192,check_sign=8192,check_word=16384) and
         s['element_sha256']==digest(struct.pack('<II',0,0xff000000)*8192), 'Staging or initial publication mismatch')
    return dict(label=path.name,frozen=manifest,result=sha(p/'result.json'),wire=sha(p/'wire.json'),
                mailbox_messages=len(wire),npu_operations=[k for _,k in operations],tx_bytes=[n for _,_,n in tx],
                rro_bytes=[n for _,_,n in rro],element_sha256=s['element_sha256'],element_effects=s['element_effects'],
                journal=s['host_journal'],
                journal_bytes=30356,open_matched_protected_spans=15,allocated=3,published=1,
                duplicate_prepare=-16,original_radio_entry_unadvanced=True,
                radio_commands=0,phase='building',physical_drains=0,capacity=capacity(joined['allocations'],tx,rro))


def report(compare_path,repeat_path,pair_label,stage_label):
    need(all(re.fullmatch('[a-z][a-z0-9-]{0,24}',s) for s in (pair_label,stage_label)),'Invalid replay label')
    need(sha(PRE/'EVIDENCE.json')==EVIDENCE,'Wrong predecessor')
    prior=json.loads((PRE/'EVIDENCE.json').read_bytes())
    need(not compare_path.samefile(repeat_path) and sha(compare_path)==sha(repeat_path),
         'Two distinct identical differential runs are required')
    expected=comparison_sources()
    for records in (compare_path,repeat_path):
        run=records.parent.parent
        need(records.name=='records.json' and records.parent.name=='proof' and run.parent.resolve()==AREA and
             json.loads((run/'inputs.json').read_bytes())==expected and
             all(sha(run/'inputs'/pin)==pin for pin in expected.values()), 'Wrong isolated comparison sources')
    path=AREA/pair_label;frozen=source(path,prior);proof=path/'proof'
    pd=json.loads((proof/'result.json').read_bytes());r=pd['response']
    need(pd['mode']=='native-reset' and not pd['hardware'] and pd['source_lock']==prior['source_lock'] and
         pd['modules']==prior['modules'] and pd['wire_count']==23 and pd['parked']==[1]*8 and not any(pd['drain_state'])
         and sha(proof/'wire.json')==prior['runs']['chain']['wire'] and not r['physical_drain'] and not r['hardware']
         and r['provider_callbacks']==28 and r['pci_error']==-5 and r['reprobes']==[-16,-16] and
         r['poll']==dict(reads=101,sleeps=101,success=False), 'Wrong current paired owner')
    single=LAST/prior['runs']['chain']['label']/'proof/result.json'
    need(sha(single)==prior['runs']['chain']['result'],'Wrong single-function reference')
    old=json.loads(single.read_bytes())
    before={x['name']:x['bar'] for x in old['queues']};after=r['geometry']
    need(before.keys()==after.keys() and len(after)==16,'Changed queue set')
    moved={k:[before[k],v] for k,v in after.items() if before[k]!=v}
    need(set(moved)=={'tx0','band2','rro2','txfree2'} and all(b-a==0x4000 for a,b in moved.values())
         and r['routing']=={'0xd7030':0x100001,'0xd4154':8,'0xd7500':20,'0xd7508':0}
         and r['hold']==old['response']['retained'] and r['transfer']['retired']==842 and r['transfer']['wraps']==6
         and r['ingress']['devm_free_irq']==4 and r['ingress']['pci_free_irq_vectors']==2,
         'Wrong routing, resource retention or vector lifetime')
    return dict(source_lock=prior['source_lock'],predecessor=EVIDENCE,modules=prior['modules'],older_modules={
                k:v for k,v in json.loads((HERE.parent/'2026-09-23-nonoc-flash/summary.json').read_bytes())[
                    'installed_module_sha256'].items() if k in ('mt76.ko','mt76-connac-lib.ko','mt7996e.ko')},
                comparison=checked_comparison(compare_path,r,prior),comparison_input=sha(compare_path),
                comparison_sources={f:sha(HERE/f) for f in ('cohorts.py','compare_vm.py','trace_compare.py','compare_proof.py')},
                joined=dict(label=pair_label,frozen=frozen,result=sha(proof/'result.json'),wire=sha(proof/'wire.json'),
                            moved_requested_registers=moved,routing=r['routing'],irq_handlers_freed=4,pci_vectors_freed=2,
                            pci_return=-5,reprobe_returns=r['reprobes'],transfer=r['transfer'],poll=r['poll']),
                independent_npu=npu_run(AREA/stage_label,prior,pd),current_radio_ready=False,current_fit=False,hardware=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('comparison',type=Path);p.add_argument('repeat',type=Path);p.add_argument('out',type=Path)
    p.add_argument('--pair',default='paired-b');p.add_argument('--stage',required=True)
    a=p.parse_args();doc=report(a.comparison,a.repeat,a.pair,a.stage)
    with a.out.open('x') as f:f.write(json.dumps(doc,indent=2)+'\n')
