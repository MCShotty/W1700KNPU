"""Verify the original current-module guest and its STATUS without interpreting idle as retirement."""
import argparse
import json
import re
import sys
from cohort import AREA,HERE,HW,LOCK,PARENT,R5,ROOT,need,sha,get
PRE=HERE.parent/'2026-12-04-pcie-tail-credits';sys.path.insert(0,str(PRE))
from audit_tail import effects,LAYOUT,lines,sites,READER,MEM
from audit_hw import audit
from status_wire import verify_status


def startup(label,*,series='r5',lock=LOCK,radio=R5,parent=PARENT,radio_file='rro-fix-a/mt7996e.ko',
            label_pattern=None,expected_selection=None):
    pattern=label_pattern if label_pattern is not None else ('current' if series=='r5' else 'hold')+r'-[a-z]+'
    need(re.fullmatch(pattern,label),'Unexpected run');base=AREA/label;p=base/'proof'
    t=p/'trial-01';inputs=base/'trials/01';pins=get(base/'inputs.json');src=base/'inputs'
    old=AREA.parent/'rro-constructor/full-d/inputs'
    for pin in set(pins.values()):
        f=src/pin;need(sha(f if f.is_file() else old/pin)==pin,'Frozen source drift')
    selection=get(base/'cohort.json')
    expected=expected_selection if expected_selection is not None else dict(lock=lock,radio=radio,predecessor=parent)
    need(selection==expected and pins['firmware/source-lock.json']==lock and
         pins[str((AREA/radio_file).relative_to(ROOT))]==radio,'Not the selected full-module reset')
    trial=get(inputs.with_suffix('.json'));extra=get(inputs/'profile.json')['extra']
    for n,pin in {**trial,**extra}.items():need(sha(inputs/n)==pin,'Changed trial input')
    ctor=get(p/'result.json');selected=get(p/'selected-cohort.json');live=get(p/'live.json')
    need(ctor['lock']==lock and ctor['full_constructor'] and ctor['radio_entry_unadvanced'] and not ctor['physical_drains'] and
         selected['constructor']==live['result']==sha(p/'result.json') and selected['radio']==radio and
         selected['entry_bytes']==636 and selected['pci_frame_stopped'] and live['single_thread'] and live['copy_on_write'],
         'Incomplete selected constructor')
    rows=get(t/'wire.json');wire=audit(rows,True);ref=get(PRE/'COMPOSITE.json')
    need(wire['messages']==38 and sha(t/'wire.json')==ref['wire_sha256'] and
         sha(p/'wire.json')==selected['wire']==live['prefix'],'Wrong NPU transactions')
    need(get(t/'status.json')['status']==0 and get(t/'status.json')['parent_unchanged'],'The guest did not finish')
    sites_,pub=sites();summ={};initial={off:(511 if off==0xd4598 else 0) for plan in LAYOUT.values() for _,off,_ in plan}
    for serial in range(334,340):
        end=lines(t/f'tail-{serial}.jsonl')[-1];other=ref['tail'][str(serial)]
        obs=effects(lines(t/f'pci-{serial}.jsonl'),LAYOUT.get(serial,[]),sites_,pub,True,initial);scan=end['scan']
        need(end['at_irq_return'] and end['owners']==other['owners'] and obs==other['credits'] and
             end['hits'][READER]==other['reader_entries'] and end['hits'][MEM]==other['full_check_entries'] and
             scan==other['scan'] and scan['native']==1 and not scan['bad'] and not scan['fallback'],'Changed native firmware behavior')
        summ[str(serial)]=dict(credits=len(obs),comparisons=end['hits'][MEM],reader=end['hits'][READER],
                              scan_words=scan['words'],inode_published=end['owners']['npu_emulation_inode_state'][8])
    prev=AREA/'tail-c/proof/trial-01';need(lines(t/'host-rings.jsonl')==lines(prev/'host-rings.jsonl'),'Different HIF state')
    h=get(t/'hardware.json');hand=get(t/'handoff.json')
    need(h['wire']==339 and h['rc']==0 and h['irqs']==[70,71] and h['requested']==3 and
         h['prepared']==h['claimed']==h['running']==1 and not(h['provider_error'] or h['blocked'] or h['radio_commands']) and
         hand==get(prev/'handoff.json') and h['journal']==ctor['journal'],'Wrong complete hardware setup')
    starts=[get(t/f'{series}-start.json'),get(t/f'refill/{series}-duplicate.json')]
    need(starts[0]==starts[1] and starts[0]['entry']==selected['entry'] and starts[0]['body']==selected['entry_sha256'] and
         starts[0]['module']==radio and starts[0]['credits']==[1535,1023,255,511,1023,1535] and
         starts[0]['generic_refills']==starts[0]['rc']==0 and not starts[0]['bar_writes'] and
         get(t/'refill/status.json')['parent_unchanged'] and get(t/'refill/status.json')['status']==0,'Wrong current radio start')
    result=dict(label=label,source_lock=lock,radio=radio,full_module=True,frozen_manifest=sha(base/'inputs.json'),
                constructor=selected['constructor'],radio_entry=selected['entry'],radio_entry_hash=selected['entry_sha256'],
                compared_tx6p2=ref['wire_sha256'],requests=len(rows),wire=sha(t/'wire.json'),hardware_messages=38,
                hardware_return=h['rc'],irqs=h['irqs'],irq_requested=h['requested'],tail=summ,rro=starts[0],rro_repeat=True,
                original_radio_pci_at_mcu=True,guest_hardware_timing=False,drain=False,physical=False,full_fit=False)
    return result,t,inputs,ref,rows


def run(label):
    result,t,inputs,ref,rows=startup(label)
    success=[f.parent for f in t.glob('packet-*/status.json') if get(f)['status']==0];need(len(success)==1,'No unique successful child')
    case,=success;n=int(case.name.split('-')[1]);status=get(case/'status.json')
    lane=inputs/('packet_lane.py' if n==1 else f'packet-{n:02d}.py')
    need(status['parent_unchanged'] and status['parent']==get(t/'refill/status.json')['parent'] and
         status['source']==sha(lane) and (n==1 or get(lane.with_suffix('.json'))==sha(lane)),'Mismatched packet branch')
    packet=get(case/'packet.json');stop=get(case/'pending-stop.json')
    need(packet==ref['packet'] and stop==ref['stop_pending'],'Changed TX1 ownership or STOP result')
    status_v2=verify_status(rows,get(case/'status-wire.json'))
    need(get(case/'current-status.json')==status_v2,'Uncorrelated V2 client result')
    return dict(**result,packet=packet,pending_stop=stop,status=status_v2,packet_branch=n,packet_source=sha(lane))


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('label');ap.add_argument('--write',action='store_true');a=ap.parse_args()
    s=json.dumps(run(a.label),sort_keys=True,indent=2)+'\n'
    if a.write:(HERE/'CURRENT.json').write_text(s)
    else:print(s,end='')
