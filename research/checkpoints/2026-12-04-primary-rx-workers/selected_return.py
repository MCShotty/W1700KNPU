"""Execute full public primary requests, including the selected lane-zero defer and later reoffer."""
import argparse
from hashlib import sha256
import json
import sys
from pathlib import Path
from primary_build import HERE,STAGE,ENTRY,SITE,get,need,sha,image
from primary_views import inputs
from stage_views import inputs as previous_inputs
sys.path.insert(0,str(STAGE.with_name('2026-12-04-npu-api-workers')/'workers/06-primary-worker'))
import test_primary_rx as q

DEFER=0x840528bc
OLD='8831d0cda99c26b7007d0aa62db1348a9af521b90e9e6c2932dea5b0d88e4223'
def hashed(x):return sha256(json.dumps(x,separators=(',',':')).encode()).hexdigest()


class Live(q.Guest):
    def __init__(self,pair,lane,fifo,host,records,owned=True,held=False):
        code,data=pair;proof='REJECTED_PAIR.json' if sha256(code).hexdigest()==OLD else 'PRIMARY_PAIR.json'
        self.extent=get(HERE/proof)['build']['body_bytes']
        self.source=code[SITE-q.CODE:SITE-q.CODE+4]==image.jal(SITE,ENTRY)
        need(code[q.BUSY-q.CODE:q.BUSY-q.CODE+4]==image.jal(q.BUSY,DEFER) and
             code[DEFER-q.CODE:DEFER-q.CODE+16].hex()=='63940c006f70bbc383270d006f703bcf','Wrong selected defer')
        self.edge=[];self.links=[]
        super().__init__(code,data,DEFER,None,lane,fifo,host,records,owned,held)

    def instruction(self,u,pc,n,ctx):
        if pc in (SITE,ENTRY,q.BUSY,DEFER,q.EPILOGUE,0x8400a516):
            self.edge.append(pc)
        if pc==q.SITE:
            self.ring_link,self.ring_sp=self.r(1),self.r(2)
            need((ENTRY<self.ring_link<=ENTRY+self.extent if self.source else self.ring_link==q.RESUME)
                 and self.ring_sp%16==0,'Unbound scheduler return address')
            self.links.append(self.ring_link);self.trace.append(('submit',*self.args()))
        elif pc==q.WRITER:
            need(self.r(2)%16==0 and self.r(2)<self.ring_sp,'Unaligned scheduler/writer')
            self.trace.append(('writer',*self.args()))
        elif pc==q.BUSY:
            need(self.r(25)==0,'Unexpected selected lane at refusal')
            self.detouring=True;self.trace.append(('busy-site',))
        else:super().instruction(u,pc,n,ctx)


def trial(pair,lane,fifo,host,items,steps,**kw):
    d=Live(pair,lane,fifo,host,items,**kw);old=set();rows=[]
    for blocked,plan in steps:
        new=set(blocked)
        for h in sorted(old|new):d.arm(h,h in new)
        old=new;d.edge=[];d.links=[];trace=d.step(plan)
        out=dict(events=trace,owned=[q.rd(d.u,a+10,1)&1 for a in d.queues],cursor=q.rd(d.u,q.FIFO_CURSOR[lane],2),
                 free_count=q.rd(d.u,d.gp+0x7e4),counts={hex(o):q.rd(d.u,q.STATS+4096*lane+o) for o in q.OFFSETS},
                 descriptor=bytes(d.u.mem_read(d.slot,24)).hex(),destination=sha256(d.u.mem_read(q.DEST,q.LEN)).hexdigest(),
                 edges=d.edge,links=d.links)
        if any(mode=='retain' for mode,_ in plan):
            need(any(out['edges'][j:j+4]==[q.BUSY,DEFER,q.EPILOGUE,0x8400a516] for j in range(len(d.edge))),
                 'Never executed the complete selected defer route')
        rows.append(out)
    return rows


def compact(t):
    return [{**{k:v for k,v in r.items() if k!='events'},'event_sha256':hashed(r['events']),
             'actions':[e[0] for e in r['events'] if e[0] not in ('stats','state','sem')]} for r in t]


def run(stage_cache,primary_cache,rejected):
    if rejected:
        need(primary_cache is not None,'Supply the original rejected checked-loader cache to replay this negative control')
        proof=get(HERE/'REJECTED_PAIR.json');need(proof['build']['code']==OLD,'Not the screened first proposal')
        selected,new=[tuple((Path(primary_cache)/name/f).read_bytes() for f in ('CODE','DATA')) for name in ('selected','primary')]
        for pair,label in [(selected,'parent'),(new,'candidate')]:
            row=proof['loader']['rows'][label]
            need(tuple(sha256(x).hexdigest() for x in pair)==(row['copied'],row['runtime_data']),'Unidentified rejected loader view')
        sel=trial(selected,0,37,0,(q.A,),[([0],[('retain',q.A)])])
        failed=trial(new,0,37,0,(q.A,),[([0],[('drop',q.A)])])
        need((sel[0]['owned'],sel[0]['cursor'],failed[0]['owned'],failed[0]['cursor'])==([1],37,[0],38),'No observed regression')
        return dict(rejected_code=OLD,reason='lane-zero refusal released the source',selected=compact(sel),rejected=compact(failed))
    selected,new=inputs(primary_cache);stage=previous_inputs(stage_cache)[2];b=get(HERE/'PRIMARY_PAIR.json')['build']
    need(b['code']!=OLD,'Stock-policy proposal must remain rejected')
    E=([],[]);args=[
        ('ok-then-retain',0,511,37,(q.A,q.B),[([38],[('ok',q.A),('retain',q.B)])],{}),
        ('retain-reoffer',0,37,0,(q.A,),[([0],[('retain',q.A)]),([],[('ok',q.A)]),E],{}),
        ('lane1-success',1,19,511,(q.C,q.B),[([],[('ok',q.C)])],{}),
        ('lane1-busy',1,511,37,(q.B,),[([37],[('drop',q.B)]),E],{}),
        ('held',0,37,37,(q.A,),[([],[('held',q.A)])],{'held':True}),
        *[('unowned-'+str(g),g,123,17,(q.A,),[E],{'owned':False}) for g in (0,1)]]
    results={}
    for name,*params,kw in args:
        cohorts=[trial(pair,*params,**kw) for pair in (selected,stage,new)]
        for other in cohorts[1:]:
            need([{k:v for k,v in r.items() if k not in ('edges','links')} for r in other]==
                 [{k:v for k,v in r.items() if k not in ('edges','links')} for r in cohorts[0]],'Different live disposition: '+name)
        results[name]=dict(zip(('selected','stage','primary'),map(compact,cohorts)))
    return dict(pair=sha(HERE/'PRIMARY_PAIR.json'),cases=results,isolated=True,physical=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--stage');p.add_argument('--primary');p.add_argument('--rejected',action='store_true')
    p.add_argument('--write',action='store_true');a=p.parse_args();doc=run(a.stage,a.primary,a.rejected)
    blob=json.dumps(doc,indent=2,sort_keys=True)+'\n';path=HERE/('REJECTED_FIRST.json' if a.rejected else 'SELECTED_RETURN.json')
    if a.write:path.write_text(blob)
    else:need(blob.encode()==path.read_bytes(),'Different selected return witness')
    print(path.name,'verified')
