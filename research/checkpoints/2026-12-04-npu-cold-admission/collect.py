"""Copy verified direct-API proposals, following signed-by-digest continuations, including interrupted submissions."""
import argparse
import hashlib
import json
from pathlib import Path
import re

HERE=Path(__file__).resolve().parent
MODEL='gpt-6.2-sol';EFFORT='max';ROUTE='https://api.openai.com/v1/responses'
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,why):
    if not ok:raise ValueError(why)


def collect(dirs,final,interrupted=()):
    seen=set();result={};ed=HERE/'INTEGRATIONS.json';edits=json.loads(ed.read_bytes()) if ed.is_file() else {}
    for base in sorted(dirs[0].glob('*/receipt.json')):
        role=base.parent.name
        need(re.fullmatch(r'(?:0[1-9]|1[0-2])-[a-z0-9-]+',role),'Invalid role')
        history=[]
        for root in dirs:
            path=root/role/'receipt.json'
            if not path.is_file():continue
            blob=path.read_bytes();row=json.loads(blob)
            if row['status']=='running' and sha(blob) in interrupted:
                row=dict(row,status='interrupted')
            if row['status']=='running':
                if final:raise ValueError('Worker still running: '+role)
                continue
            need((row['role'],row['model'],row['effort'],row['endpoint'])==(role,MODEL,EFFORT,ROUTE),role)
            if history:need(row['previous_receipt_sha256']==history[-1][2],'Unbound continuation')
            ok=0;incomplete=0
            for c in row['calls']:
                if c.get('http')!=200:continue
                need(c['request_id'] not in seen and c['request_id'].startswith('req_') and c['id'].startswith('resp_')
                     and (c['returned_model'],c['returned_effort'])==(MODEL,EFFORT),'Unconfirmed API round')
                seen.add(c['request_id']);ok+=c['response_status']=='completed';incomplete+=c['response_status']=='incomplete'
            history.append((path,row,sha(blob),ok,incomplete))
        if not history or history[-1][1]['status']!='submitted':
            if final:raise ValueError('No finished submission: '+role)
            continue
        src,row,*_=history[-1];dst=HERE/'workers'/role;dst.mkdir(parents=True,exist_ok=True)
        for name,want in row['artifacts'].items():
            need(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,82}',name) and Path(name).suffix.lower() in
                 ('.c','.h','.s','.py','.ld','.json','.md','.patch'),'Unapproved artifact')
            data=(src.parent/'proposals'/name).read_bytes();need(sha(data)==want,'Bad submitted file')
            out=dst/name
            if out.exists():
                have=sha(out.read_bytes())
                if have==want or edits.get(role,{}).get(name)==dict(submitted=want,integrated=have):continue
                need(any(h['artifacts'].get(name)==have for _,h,_,_,_ in history[:-1]),'Unrecognized local edit: '+name)
            out.write_bytes(data)
        result[role]=dict(files=row['artifacts'],integrated={n:sha((dst/n).read_bytes()) for n in row['artifacts']},
            runs=[dict(status=r['status'],digest=h,completed=ok,incomplete=inc,files=r['artifacts']) for _,r,h,ok,inc in history])
    if final:need(len(result)==12,'Missing workers')
    return dict(route=ROUTE,model=MODEL,effort=EFFORT,workers=result,confirmed_responses=len(seen))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('waves',nargs='+',type=Path);p.add_argument('--final',action='store_true');a=p.parse_args()
    d=collect(a.waves,a.final)
    if a.final:(HERE/'WORKERS.json').write_text(json.dumps(d,sort_keys=True,indent=2)+'\n')
    print(len(d['workers']),'submitted roles;',d['confirmed_responses'],'confirmed API responses')
