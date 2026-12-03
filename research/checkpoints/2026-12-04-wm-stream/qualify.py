"""Audit fresh-reset transfers against the original stock file bytes and observed register I/O."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from launch import AREA,HERE,PRE,ROOT,inputs
from review import OLD,layout,workers
from images import COUNTS,ORDER,PINS,name,package_inputs,raw
from rom_asset import PIN as ROM_PIN,digest,need
from wm_input import MT76
from wm_plan import inspect_image
from stream_witness import verify

LOCK='644bab4d1a756a99484ce1842a1834a3f3379b8bf78e6814400061e758c3c1ee'
WIRE='04a72fe99c0e52b68c6666f8403d04b906eaa791cdef3b2ca01e75d51e885fa9'
PARENT='beb9d884b17300b680d3cc31a5d1cc57de933168e1af73d80ba1a7ace21a0396'
load=lambda p:json.loads(p.read_bytes())
hashbytes=lambda b:sha256(b).hexdigest()


def reference(tag,data):
    """Decode the actual packed C fields independently of the worker's parser."""
    trailer=len(data)-36;n=data[trailer+2];table=trailer-40*n;offset=0;regions=[]
    need(n==COUNTS[tag] and hashbytes(data)==PINS[tag],'Unrecognized stock input')
    for i in range(n):
        base=table+i*40
        word=lambda off:int.from_bytes(data[base+off:base+off+4],'little')
        address,length,flags=word(16),word(20),data[base+24];end=offset+length
        need(offset<end<=table,'Invalid selected region length')
        slices=[[min(end-j,4096),hashbytes(data[j:min(j+4096,end)])] for j in range(offset,end,4096)]
        regions.append(dict(index=i,offset=offset,target=address,length=length,feature=flags,
                            sha256=hashbytes(data[offset:end]),chunks=slices))
        offset=end
    plan=dict(file_sha256=PINS[tag],region_count=n,payload_bytes=offset,gap_bytes=table-offset,regions=regions)
    need(inspect_image(data)==plan,'Independent source reader and worker layout disagree')
    return plan


def check_stream_io(trace,profile,ends):
    steps=trace['steps'];initial=trace['initial'];writes=trace['doorbells'];reads=trace['index_reads']
    verified=verify(initial,steps,ring_size=128)
    need(len(initial)==10 and len(writes)==len(reads)==len(steps),'Incomplete native register trace')
    retired=0;wraps=[];peak=10;last_head=10
    for k,(step,head,samples) in enumerate(zip(steps,writes,reads),1):
        total=10+k;queued=total-retired;peak=max(peak,queued)
        advance=0 if profile=='hold' else queued if k in ends else 5 if queued>=9 else 0
        retired+=advance
        need(type(head) is int and (last_head+1)%128==head==total%128 and type(samples) is list
             and samples==[retired%128]*(2 if advance else 1) and all(type(v) is int for v in samples)
             and step['tail']==retired%128 and step['queued']==total-retired,
             'Native doorbell, sampled consumer or software ownership differs')
        if head==0:wraps.append(k)
        last_head=head
    need(verified['retired']==retired and verified['wraps']==len(wraps) and verified['peak']==peak,
         'Independent monotonic accounting differs')
    return verified,wraps


def check_file(tag,info,data,plan,posts,available,prior,head,profile):
    expected=[];requests=[];pages=0;pos=0;total=0;prev=prior
    hold=profile=='hold';stopped=False
    for i,r in enumerate(plan['regions']):
        feat=r['feature'];mode=(1<<31)|(feat&6)|(9 if feat&1 else 0)|(64 if feat&16 else 0)|(16 if tag!='WM' else 0)
        req=dict(target=r['target'],length=r['length'],mode=mode);requests.append(req)
        seq=prev%15+1;head+=1;ctrl=info['controls'][i]
        need((ctrl['index'],ctrl['cmd'],ctrl['seq'],ctrl['bytes'],ctrl['producer'])==(i,1,seq,76,head)
             and re.fullmatch('[0-9a-f]{64}',ctrl['sha256']),'Wrong native region-control packet')
        chunks=r['chunks'];take=min(len(chunks),available-pos)
        size=sum(c[0] for c in chunks[:take])
        for n,pin in chunks[:take]:
            obs=posts[pos];need((obs['length'],obs['sha256'])==(n,pin),'Posted slice differs from the selected image')
            pages+=(64+n+4095)//4096;pos+=1
        part=data[r['offset']:r['offset']+size];total+=size;stopped=take!=len(chunks)
        expected.append(dict(index=i,offset=r['offset'],expected=r['length'],published=size,chunks=take,
                             sha256=hashbytes(part),rc=-12 if stopped else 0))
        if stopped:
            need(hold and pos==116,'Unexpected short RAM publication')
            pages+=(64+chunks[take][0]+4095)//4096
            break
        prev=(seq-1+take)%15+1
    need(requests==info['requests'] and expected==info['regions'] and pages==info['allocated_pages']
         and info['published_hash']==hashbytes(data[:total]) and info['sha256']==PINS[tag] and info['file_check']==0
         and info['name']==name(tag),'Wrong source spans, native returns, file identity or allocation count')
    if not stopped:
        last=next((r['target'] for r in reversed(plan['regions']) if r['feature']&32),0)
        option=(1 if last else 0)|{'WM':0,'DSP':8,'WA':4}[tag]
        prev=prev%15+1;head+=1;ctrl=info['controls'][-1]
        need(info['fw_start']==dict(option=option,addr=last) and
             (ctrl['index'],ctrl['cmd'],ctrl['seq'],ctrl['bytes'],ctrl['producer'])==(None,2,prev,72,head)
             and len(info['controls'])==len(requests)+1,'Missing or incorrect native start control')
    else:need(info['fw_start'] is None and len(info['controls'])==len(requests),'Start after a partial file')
    need(info['start_ack_supplied'] is (profile=='chain') and info['released'] is (profile!='flow'),
         'Unexpected start response or file release')
    return pos,total,prev,head


def audit_profile(profile,label,pins,data,plans,rom,parent,boot):
    need(re.fullmatch('[a-z][a-z0-9-]{0,24}',label),'Invalid run label')
    out=AREA/label;d=load(out/'proof/result.json');tr=load(out/'proof/stream.json');r=d['response']
    manifest=out/'inputs.json';need(load(manifest)==pins,'Incomplete or different frozen inputs')
    for key,pin in pins.items():
        need(digest(ROOT/key)==pin==digest(out/'inputs'/pin),'Frozen source no longer matches: '+key)
    need(d['mode']=='native-reset' and d['source_lock']==LOCK and d['wire_count']==23 and
         digest(out/'proof/wire.json')==WIRE and len(load(out/'proof/wire.json'))==23 and
         d['modules']=={**boot['module_pins'],'mt76.ko':parent['build']['corrected']} and
         (d['loader'],d['manifest'],d['radio_mcu'])==(boot['loader'],boot['manifest'],boot['radio_mcu']) and
         d['verified']['bidirectional_checks'] is True and d['verified']['posted_pages']==7670 and
         d['parked']==[1]*8 and d['masks']==[255]*3 and d['drain_state']==[0]*13 and
         d['hardware'] is False and d['physical_irqs'] is False,'Not the selected cold host and NPU pair')
    earlier=parent['runs']['stationary']
    need(r['profile']==profile and tr['initial']==earlier['posted'] and r['prefix']==earlier['wm_command']
         and r['retained_at_start']==10 and r['device_cursor_origin']=='modeled' and
         all(r[k] is False for k in ('physical_completion','backing_reused','radio_running')),
         'Missing the same ten outstanding ROM buffers or wrong observation scope')
    tags=ORDER if profile=='chain' else ('WM',)
    need(list(r['files'])==list(tags),'Wrong file request order')
    posts=[s['post'] for s in tr['steps']];pos=0;prev=14;head=4;ends=[];assembled=sha256();consumed=sha256()
    if profile!='hold':consumed.update(rom)
    for tag in tags:
        n=sum(len(x['chunks']) for x in plans[tag]['regions']) if profile!='hold' else 116
        count,size,prev,head=check_file(tag,r['files'][tag],data[tag],plans[tag],posts[pos:pos+n],n,prev,head,profile)
        need(count==n,'Unexpected file submission count')
        pos+=n;ends.append(pos);assembled.update(data[tag][:size])
        if profile!='hold':consumed.update(data[tag][:size])
    witness,wraps=check_stream_io(tr,profile,ends)
    need(pos==len(posts)==r['producer_writes']==r['per_chunk_cleanup'] and witness==r['witness'] and
         r['native_consumer_reads']==sum(map(len,tr['index_reads'])) and r['published_sha256']==assembled.hexdigest()
         and r['consumed_sha256']==consumed.hexdigest() and r['test_peripheral_reads']==witness['retired'],
         'Submission, consumption or release transcript differs')
    if profile=='hold':
        bad=r['rejected']
        need(r['loader_error']==-12 and (bad['slot'],bad['region'],bad['chunk_one_based'],bad['queue_return'])==
             (126,2,75,-12) and bad['mapped'] is False and bad['skb'] not in {p['skb'] for p in tr['initial']+posts}
             and witness['retained']==126,'Missing bounded native backpressure')
    else:need(r['loader_error'] is None and r['rejected'] is None and not witness['retained'],'Unexpected refusal')
    if profile=='chain':
        need(r['ready']==dict(mask=7,target=7,timeout_ms=1000,tick_ms=10,reads=[1],sleep_us=[10000,20000]),
             'Expected the actual first unsatisfied ready read and sleep')
        versions={}
        for t in tags:
            trailer=data[t][-36:];value=trailer[7:17].split(b'\0')[0]+b'-'+trailer[17:32].split(b'\0')[0]
            versions[t]=hashbytes(value)
        need(r['version_writes']==versions,'Wrong file version metadata')
    else:need(r['ready'] is None and r['version_writes']=={},'Unexpected entry into post-start path')
    reuse=None
    if wraps:
        original=tr['initial'][0]
        freed=next(k for k,s in enumerate(tr['steps'],1) if original['skb'] in s['frees'])
        used=next(k for k,s in enumerate(tr['steps'],1) if s['post']['slot']==original['slot'])
        step=tr['steps'][freed-1];successor=posts[used-1]
        need(freed<used and original['slot'] in step['cleared'] and [original['dma'],original['length']] in step['unmaps']
             and successor['skb']!=original['skb'] and successor['dma']!=original['dma'],'Missing independent slot reuse')
        reuse=dict(slot=original['slot'],released_at_submission=freed,reposted_at_submission=used,distinct_buffers=True)
    return dict(label=label,result=digest(out/'proof/result.json'),trace=digest(out/'proof/stream.json'),
                frozen=digest(manifest),wire=WIRE,producer_wrap_at_submission=wraps,first_slot_reuse=reuse,**r),posts


def qualify(labels):
    p=PRE/'EVIDENCE.json';need(digest(p)==PARENT and digest(ROOT/'firmware/source-lock.json')==LOCK,'Wrong predecessor')
    parent=load(p);boot=load(HERE.parent/'2026-12-03-tx6-pci-dma/EVIDENCE.json')
    archives=package_inputs();data={t:raw(t) for t in ORDER};plans={t:reference(t,data[t]) for t in ORDER}
    region,=load(OLD/'EVIDENCE.json')['patch']['layout']['regions']
    rom=(MT76/'firmware/mt7996/mt7996_rom_patch.bin').read_bytes();need(hashbytes(rom)==ROM_PIN,'Wrong ROM input')
    rom=rom[region['offset']:region['offset']+region['length']];need(hashbytes(rom)==region['sha256'],'Wrong ROM span')
    pins,_=inputs();rows={};posted={}
    for profile,label in labels.items():
        rows[profile],posted[profile]=audit_profile(profile,label,pins,data,plans,rom,parent,boot)
    need(set(rows)=={'flow','hold','chain'} and len({r['result'] for r in rows.values()})==3 and
         len({r['frozen'] for r in rows.values()})==1 and posted['chain'][:654]==posted['flow']
         and posted['flow'][:116]==posted['hold'],'Not independent, matched runs')
    return dict(source_lock=LOCK,predecessor=PARENT,assets=archives,
                source={t:dict(file_bytes=len(data[t]),payload_bytes=v['payload_bytes'],gap_bytes=v['gap_bytes'],
                               region_count=v['region_count'],build_date=data[t][-19:-4].split(b'\0')[0].decode('ascii'))
                        for t,v in plans.items()},
                runs=rows,layout=layout(),workers=workers(),board=False,physical_dma=False,radio_running=False,full_fit=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('out',type=Path);p.add_argument('--chain',default='chain-b')
    p.add_argument('--flow',default='flow-a');p.add_argument('--hold',default='hold-a');a=p.parse_args()
    result=qualify({'flow':a.flow,'hold':a.hold,'chain':a.chain})
    with a.out.open('x') as f:json.dump(result,f,indent=2);f.write('\n')
