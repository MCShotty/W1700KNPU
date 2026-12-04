"""Bind confirmed direct API replies to the scoped files that were actually qualified."""
import argparse
import hashlib
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent
PROOFS={1:['SHAPES','COOPERATIVE','UNIT_CHECKS'],2:['STAGE_PRESSURE','UNIT_CHECKS'],3:['SHAPES','STAGE_PRESSURE','UNIT_CHECKS'],
        4:['SHAPES','UNIT_CHECKS'],5:['STAGE_PRESSURE'],6:['ROLLOVER','UNIT_CHECKS'],7:['STAGE_PRESSURE'],
        8:['STAGE_RAW','STAGE_PAIR'],9:['STAGE_BOOT','UNIT_CHECKS'],10:['STAGE_LINUX','UNIT_CHECKS'],
        11:['OWNER_STAGE','OWNER_AUDIT','UNIT_CHECKS'],12:['STAGE_BRIDGE','UNIT_CHECKS']}
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def need(ok,reason):
    if not ok:raise ValueError(reason)


def summarize(wave,repairs):
    route='https://api.openai.com/v1/responses';model='gpt-6.2-sol';effort='max';seen=set();out={}
    def read_receipt(src,role):
        f=src/role/'receipt.json';r=json.loads(f.read_bytes())
        need((r['status'],r['role'],r['endpoint'],r['model'],r['effort'])==('submitted',role,route,model,effort),role)
        for c in r['calls']:
            need((c['http'],c['response_status'],c['returned_model'],c['returned_effort'])==(200,'completed',model,effort)
                 and c['id'].startswith('resp_') and c['request_id'].startswith('req_') and c['request_id'] not in seen,role)
            seen.add(c['request_id'])
        for k,v in r['artifacts'].items():need(sha(f.parent/'proposals'/k)==v,role+'/'+k)
        return r,dict(receipt_sha256=sha(f),confirmed_calls=len(r['calls']),files=r['artifacts'])
    for p in sorted((HERE/'workers').iterdir()):
        n=int(p.name[:2]);r,row=read_receipt(wave,p.name);files=row['files']
        if (repairs/p.name/'receipt.json').is_file():
            r,extra=read_receipt(repairs,p.name)
            need(r['previous_receipt_sha256']==row['receipt_sha256'],'Unbound continuation')
            row['continuation']=extra;files=extra['files']
        have={f.name:sha(f) for f in p.iterdir() if f.is_file()}
        need(have.keys()==files.keys(),'Different artifact set: '+p.name)
        delta={k:h for k,h in have.items() if h!=files[k]}
        allow={8:{'verify_stage_delta.py'},12:{'bridge_probe.py'}}.get(n,set())
        need(delta.keys()==allow,'Unexpected integration delta: '+p.name)
        row['integrated_files']=have;row['proofs']={k+'.json':sha(HERE/(k+'.json')) for k in PROOFS[n]};out[p.name]=row
    need(len(out)==12,'Expected all workers')
    return dict(roles=out,route=route,model=model,effort=effort,confirmed_calls=len(seen),production=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('wave',type=Path);p.add_argument('repairs',type=Path);p.add_argument('--write',action='store_true')
    a=p.parse_args();doc=summarize(a.wave,a.repairs);blob=json.dumps(doc,indent=2,sort_keys=True)+'\n';dst=HERE/'WORKERS.json'
    if a.write:dst.write_text(blob)
    elif dst.read_bytes()!=blob.encode():raise ValueError('API worker provenance differs')
    print(len(doc['roles']),'workers,',doc['confirmed_calls'],'completed direct API rounds')
