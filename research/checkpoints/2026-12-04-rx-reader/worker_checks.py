"""Check the implementation workers against real artifacts and compact their observed results."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from reader_build import HERE,ROOT,WORK,INGRESS,CK,published,build,parent,need,sha,get,digest
from reader_guest import Reader,r,oracle
from many_linux import Host
from tickets import CASES,frozen

for p in sorted((HERE/'workers').iterdir()):sys.path.insert(0,str(p))
import block_footprint,credit_oracle,station_reread,qualify_reader_linux,verify_reader_delta,rx_irq_evidence


def linux(imgs,tmp):
    host=Host(tmp);doc=qualify_reader_linux.run(imgs[0],imgs[2],host)
    rows=doc.pop('trials')
    need(len(rows)==16 and not any(doc[k] for k in ('physical','irq_injected','mac80211_acceptance','drain_observed','installable')),
         'Unexpected Linux scope')
    doc['trials']=[{**{k:v for k,v in t.items() if k!='controls'},'retention':[len(t['controls']),digest(frozen(t['controls']))]}
                   for t in rows]
    doc['full_observations']=digest(frozen(rows))
    return doc


def credit_checks():
    rows=get(HERE/'TICKETS.json')['trials'];checked=[]
    for c,row in zip(CASES,rows,strict=True):
        if c.phase_miss:continue
        base=r.ADDRESS if c.selector==0x400 else 0x45300000
        counter=row['credit_stats'];cfg=credit_oracle.Primary(c.selector,c.first,base,r.PORT,r.BANK,r.RECYCLE,8191,
                                      row['head'],(counter,0xfffffffd) if counter else None)
        ts=[credit_oracle.Ticket(e['count'] if e['count']>=0 else None,tuple(e['blocks']),
             0 if e['count']>0 and e['count']%5==0 else None) for e in row['source_rows']]
        events=[]
        for op,a,z,v in row['focus']:
            if op=='r':
                if (a-r.BANK)%128==0x78:events.append(('load',a,z,v))
            elif a not in (r.IND_GEN,r.PORT+0x108):
                events.append(('mmio' if a==r.PORT else 'store',a,z,v))
        credit_oracle.check_trace(cfg,ts,events)
        checked.append(dict(name=c.name,events=len(events),sha256=digest(frozen(events))))
    return checked


def controls(imgs,tmp):
    _,pr,new,meta=build(tmp)
    pins=meta['production_lock_sha256']
    audit=verify_reader_delta.verify(pr,new,tmp/'reader.elf',get(parent.i['RAW']/'manifest.json'),lock_fingerprints=(pins,pins))
    binding=station_reread.run(imgs[0],imgs[2])
    need(binding['ok'],'Generation reread failed: '+str([(t['name'],t['checks']) for t in binding['trials'] if not
        all(j['match'] for j in t['checks'].values())])[:700])
    stations=[dict(name=t['name'],reaction=t['reaction'],returned=t['reader']['returned'],fired=t['reader']['fired'],
                   events=len(t['reader']['trace']),trace=digest(frozen(t['reader']['trace']))) for t in binding['trials']]
    footprints=[]
    for v in block_footprint.VECTORS:
        for image,b in ((imgs[1],None),(imgs[2],meta)):block_footprint.check_vector(Reader,r,image,b,v)
        footprints.append(v[0])
    gh=CK/'2026-09-05-npu-reset/ghidra-current-rv32-concurrent-final/en7581_MT7996_npu_rv32.bin.txt'
    need(sha(gh)=='08b3cf7e1da9a7e2ce39a184bedb74e271397be4425707070764de5f86059a5e','Listing changed')
    text=gh.read_text();seg=text.split('FUNCTION FUN_ram_8400c284 @ ram:8400c284',1)[1].split('\nFUNCTION ',1)[0]
    irq=rx_irq_evidence.classify(get(WORK/'BINDINGS.json'),get(CK/'2026-12-04-tx7-joint-irq/IRQ_ROUTE.json'),seg)
    return dict(raw_audit=audit,credit_oracle=credit_checks(),station=stations,block_footprints=footprints,irq=irq,physical=False)


def routes(imgs,tmp):
    import singleton_schedules as s
    import reader_caller as c
    singles=s.run(imgs[0],imgs[2]);caller=c.analyse(*imgs[0],r,full_backoff=True)
    need(len(singles['cases'])==9 and len(caller['verified'])==1 and not caller['rejected'],'Incomplete caller or route suite')
    poll=get(HERE/'POLL.json')
    need(caller['verified'][0]['selected_cases']==poll['trials'],'Callsite and three-pair witness disagree')
    return dict(singletons=singles,caller=caller,poll=sha(HERE/'POLL.json'),type4=sha(HERE/'TYPE4.json'),physical=False)


def main():
    modes={'linux':(linux,'LINUX.json'),'controls':(controls,'CONTROLS.json'),'routes':(routes,'ROUTES.json')}
    a=argparse.ArgumentParser();a.add_argument('part',choices=modes);a.add_argument('--write',action='store_true')
    args=a.parse_args()
    with TemporaryDirectory(dir='/dev/shm') as t:
        t=Path(t);p=t/'publication';p.mkdir();q=t/'trial';q.mkdir();imgs,proof=published(p)
        need(proof==get(HERE/'READER_PAIR.json'),'Published images differ')
        check,name=modes[args.part];result=check(imgs,q);result['reader_pair']=sha(HERE/'READER_PAIR.json')
    raw=json.dumps(result,indent=2,sort_keys=True)+'\n';p=HERE/name
    if args.write:p.write_text(raw)
    else:need(p.read_bytes()==raw.encode(),'Worker replay differs: '+args.part)
    print(args.part,'passed',p.name)


if __name__=='__main__':main()
