"""Verify each stock input, ordered transport call, serialized packet and final BAR read."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from cohorts import HERE, PRE, ROOT, digest, historical_topology, need
from trace_compare import compare


def seal(rows):
    return sha256(json.dumps(rows,separators=(',',':')).encode()).hexdigest()


def checked_comparison(path, joined, prior):
    rows=json.loads(path.read_bytes())
    keys={a+'-'+b for a in ('old','current') for b in ('single','unmatched','paired')}
    need(rows.keys()==keys,'Incomplete topology grid')
    master=rows['old-paired'];stats=Counter(r[0] for r in master['commands'])
    need(stats=={16:2,5:1,7:1,1:18,2:3,238:842},'Unexpected stock command distribution')
    sem,mask,reg=0x80000001,7,0xe00f0
    names=['mediatek/mt7996/mt7996_'+k+'.bin' for k in ('rom_patch','wm','dsp','wa')]
    expected_dates=['____000000-'+prior['historical']['files'][Path(n).name]['build_time'] for n in names[1:]]
    summary={}
    for k,r in rows.items():
        a,b=k.split('-')
        paired=b=='paired'
        recog=[] if b=='single' else [['primary-write',sem],['companion-read',sem if paired else 0]]
        if a=='current' and paired:recog.append(['companion-read',sem])
        expected=[['write',0xe0010,2],['read',0xe0010,2],['write',0xe0014,1]]
        if paired:expected.extend([['write',0xe0020,2],['read',0xe0020,2],['write',0xe0024,1]])
        polls=[[0xe0010,4,0,500,10]]+([[0xe0020,4,0,500,10]] if paired else [])+[[reg,mask,1,1000,10],[reg,mask,7,1000,10]]
        need(r['cohort']==a and r['topology']==b and r['recognition']==recog and r['rc']==-5 and
             r['lookups']==r['released']==names and r['versions']==expected_dates and r['polls']==polls and
             r['access']==expected+[['read',reg,1]]*102 and r['ready_reader']==['mt7996_rr','mt76_mmio_rr']*102 and
             r['sleeps']==101 and r['cleanups']==842 and
             (['device_link_add',1] in r['pci'])==(a=='current' and paired) and not r['hardware'],
             'Incorrect paired or unpaired startup: '+k)
        for what in ('commands','packets'):
            need(compare(r[what],master[what])==dict(equal=True,left_count=867,right_count=867,matched_prefix=867,
                                                    first_difference=None), 'Different '+what+' for '+k)
        need(r['controls']==master['controls'] and [v[2] for v in r['controls'] if v[0]=='start']==[1,8,4],
             'Wrong native region or start controls')
        summary[k]=dict(recognition_reads=sum(x[0]=='companion-read' for x in recog),
                        ownership_polls=2 if paired else 1,ready_reads=101,kernel_link=a=='current' and paired)
    need(joined['radio_access']==master['access'] and compare(joined['commands'],master['commands'])['equal'] and
         compare(joined['packets'],master['packets'])['equal'], 'Real queue submission differs from the isolated packetizer')
    need(all(p[1]==(p[0]!=238) and q[2]-p[2]==(0 if p[0]==238 else 64)
             for p,q in zip(master['commands'],master['packets'],strict=True)), 'Wrong ACK mode or packet header length')
    previous=(HERE.parent/'2026-12-04-wm-stream/EVIDENCE.json').read_bytes()
    need(digest(previous)==prior['predecessor'],'Previous stream receipt differs')
    baseline=json.loads(previous)['runs']['chain']
    raw=(ROOT/'.local/maintenance-disk-20261204/wm-stream'/baseline['label']/'proof/stream.json').read_bytes()
    need(digest(raw)==baseline['trace'],'Wrong prior FWDL descriptor witness')
    stream=json.loads(raw);leased=stream['initial']+[v['post'] for v in stream['steps']]
    need([v[2:] for v in master['packets'] if v[0]==238]==[[v['length'],v['sha256']] for v in leased],
         'Scatter packet differs from previous actual DMA descriptor data')
    ram=[v for tag in ('WM','DSP','WA') for v in baseline['files'][tag]['controls']]
    need([v[3] for v in master['packets'] if v[0] in (1,2)]==[v['sha256'] for v in ram],
         'RAM control descriptor differs from previous actual WM queue')
    return dict(cases=summary,commands=dict(stats),scatter=842,controls=25,transport_sha256=seal(master['commands']),
                packets_sha256=seal(master['packets']),header_bytes=64,starts=[x[1:] for x in master['controls'] if x[0]=='start'],
                ready_read_path=['mt7996_rr','mt76_mmio_rr','primary BAR+0xe00f0'],
                matched_fresh_pci_submissions=867,previous_scatter_descriptors=len(leased),previous_ram_controls=len(ram),
                matched_headroom='zeroed test skbs',historical=historical_topology())
