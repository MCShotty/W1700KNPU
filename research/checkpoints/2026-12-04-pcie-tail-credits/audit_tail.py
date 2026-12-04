"""Verify actual native credit effects separately from acknowledged cold commands."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];HW=HERE.parent/'2026-12-04-npu-hw-start'
sys.path.insert(0,str(HW))
from audit_hw import audit,check
from qualify import AREA,qualify,supervisor
PAIR=ROOT/'.local/npu-build-scratch/native-c2/dec03-r38728-cold-probe/pair-main-a/logical/checked-pair'
IMAGE=PAIR/'pcie-tail/native-pcie-tail.elf'
PIN='630631379abd7f87efccad46f6c6fbdc7674ba71efc451015397c9551ab03a8d'
LAYOUT={335:[(0xba18,0xd4588,1535)],336:[(0xba30,0xd8568,1023)],
        337:list(zip((0xb9ae,0xb9c0,0xb9d2,0xb9ea,0xba00),(0xd45a8,0xd45b8,0xd45c8,0xa048,0xd4598),(255,511,1023,1535,511)))}
MEM='npu_cold_txdone_memory_live';READER='npu_emulation_desc10_read'


def get(p):return json.loads(p.read_bytes())
def sha(p):return sha256(p.read_bytes()).hexdigest()
def lines(p):return [json.loads(s) for s in p.read_text().splitlines()] if p.is_file() else []


def sites():
    check(sha(IMAGE)==PIN,'Changed linked credit store image')
    with IMAGE.open('rb') as fd:
        elf=ELFFile(fd);tab=elf.get_section_by_name('.symtab');s=elf.get_section_by_name('.text')
        addr=s['sh_addr'];code=s.data()
        def sym(name):
            v,=tab.get_symbol_by_name('npu_emulation_pcie_tail_'+name);return v
        pubs=sym('publish');result={}
        for row in LAYOUT.values():
            for source,_,_ in row:
                store=sym(f'{source:x}_store')['st_value'];prefix=code[store-68-addr:store-addr]
                regs=[1,5,6,7,28,29,30,31,10,11,12,13,14,15,16,17]
                words=[(4*i<<20)|(2<<15)|(2<<12)|(r<<7)|3 for i,r in enumerate(regs)]+[0x0ff0000f]
                check(prefix==b''.join(v.to_bytes(4,'little') for v in words),'Unexpected native store block')
                result[source]=store
        return result,(pubs['st_value'],pubs['st_value']+pubs['st_size'])


def effects(raw,wanted,sy,publish,done,initial):
    result=[];rb=0
    for event in raw:
        i=len(result) if event['kind']=='store' else rb
        check(i<len(wanted) and event['lease']==1,'Unexpected register event')
        site,offset,value=wanted[i];address=0x20000000+offset
        check((event['addr'],event['value'])==(address,value),'Wrong cell/value')
        if event['kind']=='store':
            check(rb==i and event['before']==initial[offset] and event['pc'] in (sy[site]-68,sy[site]),
                  'Store not from its selected straight-line block')
            result.append(dict(stock_pc=0x84000000+site,linked_store=sy[site],mmio_pc=event['pc'],
                               register=offset,old=event['before'],value=value,readback=False))
        else:
            check(event['kind']=='readback' and len(result)==i+1 and event['before'] is None and
                  publish[0]<=event['pc']<publish[1],'No original publication readback')
            result[i]['readback']=True;rb+=1
    if done:check(len(result)==rb==len(wanted),'Incomplete register effects on acknowledged command')
    return result


def audit_run(label,trial):
    base=AREA/label;t=base/'proof'/f'trial-{trial:02d}';parent=qualify(label,trial)
    rows=get(t/'wire.json');wire=audit(rows,False);old=get(AREA/'start-d/proof/trial-02/wire.json')
    check(rows[:334]==old,'Cold startup no longer has matching antecedents')
    sy,pub=sites();results={};mode=get(base/'trials'/f'{trial:02d}'/'profile.json')['profile']
    posted=get(base/'proof/result.json')['prefix']['posted']
    check([posted[n] for n in ('rro0','rro2','txfree0')]==[0,0,511],'Different initial RX allocation')
    initial={off:posted.get(n,0) for off,n in zip((0xd4588,0xd8568,0xd45a8,0xd45b8,0xd45c8,0xa048,0xd4598),
             ('rro0','rro2','msdu0','msdu1','msdu2','rro-ind','txfree0'))}
    for serial in range(334,340):
        history=lines(t/f'tail-{serial}.jsonl');raw=lines(t/f'pci-{serial}.jsonl');ack=len(rows)>=serial
        if not history and not raw:
            check(not ack,'Missing observed completed command');continue
        if ack:check(history[-1]['at_irq_return'],'Missing actual IRQ return')
        for x in history:
            check(all(v[2]==0 for v in x['owners'].values()) and len(x['receiver'])==len(x['gate'])==len(x['callback'])==1,
                  'Incomplete native entry or faulted owner')
        for a,b in zip(history,history[1:]):
            check(a['ms']<b['ms'] and all(a['hits'][k]<=b['hits'][k] for k in a['hits']),'Counter regression')
        x=history[-1] if history else None;sc=x.get('scan') if x else None
        if x:check((sc is not None)==(mode=='packet-scan'),'Incorrect execution profile')
        if sc:
            check(not sc['bad'] and sc['words']==sc['translated']*20998 and (not ack or sc['native']==1 and
                  not sc['pending'] and not sc['fallback']),'Unqualified RAM scan mode')
        writes=effects(raw,LAYOUT.get(serial,[]),sy,pub,ack,initial)
        if ack and serial in LAYOUT:
            i=serial-335;n=(2,4,9)[i];mask=(1<<(i+1))-1
            check(x['owners']['npu_emulation_pcie_tail_state']==[0x31545043,1,0,0,i,mask,mask,n,n,(1<<n)-1],
                  'Incorrect PCIe ownership header')
        if ack and serial in (338,339):
            i=serial-338;n=(1030,1036)[i]
            h=x['owners']['npu_emulation_inode_state']
            check(h[:5]==[0x31444e49,1,0,0,i] and h[7:9]==[n,n],'Incomplete INODE ownership')
        results[str(serial)]=dict(acknowledged=ack,credits=writes,checkpoints=len(history),
            reader_entries=x['hits'][READER] if x else None,full_check_entries=x['hits'][MEM] if x else None,
            guest_return=x['at_irq_return'] if x else False,scan=sc,elapsed_ms=x['ms'] if x else None,
            owners=x['owners'] if x else None)
    cross=None;short=None;stop=None;corrected=None;passing=None;startup=None
    if mode=='packet-scan':
        ref=get(HERE/'NATIVE.json')
        reference=get(AREA/ref['label']/'proof'/f'trial-{ref["trial"]:02d}'/'wire.json')
        check(len(rows)>=len(reference) and rows[:len(reference)]==reference,'Native and composite wire differ')
        common=[]
        for key,old_summary in ref['tail'].items():
            if key not in results:continue
            new=results[key]
            if old_summary['acknowledged']:
                check(new['acknowledged'] and new['full_check_entries']==old_summary['full_check_entries'] and
                      new['reader_entries']+new['scan']['words']==old_summary['reader_entries'] and
                      new['owners']==old_summary['owners'],'Read sweep or native owner disagrees at '+key)
                common.append(int(key))
            count=len(old_summary['credits'])
            check(new['credits'][:count]==old_summary['credits'],'Register observation disagrees at '+key)
        cross=dict(native_wire_rows=len(reference),same_completed_read_counts=common,
                   same_native_register_events=sum(len(x['credits']) for x in ref['tail'].values()))
        hs=lines(t/'host-rings.jsonl')
        index=initial.copy()
        for row in hs:
            ser=row['serial'];check(335<=ser<=len(rows) and row['flags']==7 and row['rc']==0,'Uncorrelated ARM ring sample')
            index.update({e['register']:e['value'] for e in results[str(ser)]['credits']})
            for name,v in row['rings'].items():
                if name in ('rro0','rro2','msdu0','msdu1','msdu2','rro-ind','tx1','tx0'):
                    check(v['registers'][0]==wire['descriptor_bases'][name]!=v['retained_dma'] and v['queued']==0,
                          'Driver retained the wrong descriptor owner')
                else:check(name=='txfree0' and v['registers'][0]==v['retained_dma']==wire['event'] and v['queued']==511,
                           'Event ring is not shared with Linux')
                if v['base']+8 in index:check(v['registers'][2]==index[v['base']+8],'ARM did not observe firmware credit')
        check([r['serial'] for r in hs]==list(range(335,len(rows)+1)),'Missing host ring readback')
        if parent['native_hardware_return']==0:
            calls=get(t/'refill/rro-frontier.json')['calls']
            h=get(t/'hardware.json');hand=get(t/'handoff.json')
            check([(r['stage'],r['rc'],r['first'],r['after']) for r in calls if r['stage'] in ('hardware','duplicate')]==
                  [('hardware',0,301,339),('duplicate',-16,339,339)],'Missing hardware and duplicate return')
            startup=dict(messages=38,rc=h['rc'],irqs=h['irqs'],duplicate_rc=-16,duplicate_wire=0,
                    claimed=h['claimed'],prepared=h['prepared'],irq_running=h['running'],requested=h['requested'],
                    radio_commands=h['radio_commands'],worker_parked=hand['parked'],original_pci_unadvanced=True)
        for f in t.glob('packet-*/limited-refill.json'):
            if not (f.parent/'status.json').exists() or get(f.parent/'status.json')['status']:continue
            d=get(f);a=d['indices_before'];b=d['indices_after']
            status=get(f.parent/'status.json');num=int(f.parent.name.split('-')[1])
            source=base/'trials'/f'{trial:02d}'/('packet_lane.py' if num==1 else f'packet-{num:02d}.py')
            check(status['parent_unchanged'] and sha(source)==status['source'] and parent['packet']==get(f.parent/'packet.json'),
                  'Unqualified packet child or trial source')
            if num>1:check(get(source.with_suffix('.json'))==status['source'],'Retry pin differs')
            passing=dict(case=num,source=status['source'],programmed_parent=status['parent'])
            check(a[2]==1535 and b==[a[0],a[1],1,a[3]] and d['native_base']!=d['retained_dma'] and
                  d['qid']==8,'Unexpected first refill')
            check(d['next_qid']==10 and d['linux_pages']==1 and d['linux_descriptors_changed'] and
                  d['native_descriptors_unchanged'] and d['second_allocation_empty'] and d['tx_token_still_held'],
                  'Wrong short Linux refill evidence')
            short=d
            hard=(f.parent/'pending-stop.json');guard=(f.parent/'corrected-rro.json')
            if b'R5_TRIAL = True' in source.read_bytes():
                corrected=get(guard);stop=get(hard)
                check(corrected['module']==get(HERE/'TX6P3.json')['module']['module'] and
                      corrected['entry_hash']=='1aa4744c5c05b6a38bb433f0eb23f2f4009ba9a49f56f434ca3d653824dadeca' and
                      corrected['queue_ids']==[8,10,11,12,13,17] and corrected['credits']==[1535,1023,255,511,1023,1535] and
                      corrected['rc']==corrected['bar_writes']==corrected['generic_refills']==0 and
                      corrected['native_irq_checks']==1 and corrected['napi_masks_unchanged'] and not corrected['full_new_radio_boot'],
                      'Wrong r5 side-by-side guards')
                check(stop['rc']==-22 and stop['selector']==4 and stop['api']==24 and stop['new_wire']==0 and
                      stop['token']==8192 and stop['retained'] and not stop['reused'] and not stop['txfree'] and
                      not stop['physical_drains'] and stop['barrier']=={'npu_barrier_'+k:v for k,v in
                      [('workers_parked',1),('reclaimable',0),('prepare',0),('release',0),('arm',0)]},
                      'Wrong retained pending-TX STOP evidence')
            else:check(not hard.exists() and not guard.exists(),'Unpinned r5 trial')
    return dict(label=label,trial=trial,mode=mode,wire_sha256=sha(t/'wire.json'),acknowledgements=len(rows),
                prefix334=sha(AREA/'start-d/proof/trial-02/wire.json'),tail=results,checked_pair_store_component=PIN,
                hardware=parent['native_hardware_return'],refill=parent['refill'],packet=parent['packet'],
                service_stop=parent.get('service_stop'),crosscheck=cross,limited_refill=short,
                **(dict(startup=startup,packet_child=passing,stop_pending=stop,corrected_rro=corrected) if mode=='packet-scan' else {}),
                frozen_extra=parent['trial_extra'],source_lock=parent['source_lock'],
                hardware_test=False,physical_drain=False,current_radio_ready=False,full_fit=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('label');ap.add_argument('trial',type=int)
    ap.add_argument('--service',action='store_true');ap.add_argument('--write',action='store_true');args=ap.parse_args()
    if args.service:supervisor(args.label)
    doc=audit_run(args.label,args.trial);s=json.dumps(doc,sort_keys=True,indent=2)+'\n'
    if args.write:(HERE/('NATIVE.json' if doc['mode']=='packet' else 'COMPOSITE.json')).write_text(s)
    else:print(s,end='')
