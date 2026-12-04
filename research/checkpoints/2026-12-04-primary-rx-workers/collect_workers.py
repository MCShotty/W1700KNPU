"""Import only completed, hash-verified proposals from the authorized direct API runner."""
import argparse
import hashlib
import json
from pathlib import Path
import re

HERE=Path(__file__).resolve().parent
def sha(blob):return hashlib.sha256(blob).hexdigest()


def collect(base,updates,require_all):
    result={};ids=set()
    path=HERE/'INTEGRATIONS.json';edits=json.loads(path.read_bytes()) if path.is_file() else {}
    for f in sorted(base.glob('*/receipt.json')):
        role=f.parent.name
        if not re.fullmatch(r'(?:0[1-9]|1[0-2])-[a-z0-9-]+',role):raise ValueError('Invalid role')
        def read(path):
            r=json.loads(path.read_bytes())
            if r['status']!='submitted':return None
            if (r['role'],r['endpoint'],r['model'],r['effort'])!=(role,'https://api.openai.com/v1/responses','gpt-6.2-sol','max'):
                raise ValueError('Wrong worker route')
            for c in r['calls']:
                if (c['http'],c['response_status'],c['returned_model'],c['returned_effort'])!=(200,'completed','gpt-6.2-sol','max') or c['request_id'] in ids:
                    raise ValueError('Unconfirmed completed API round')
                ids.add(c['request_id'])
            return r
        original=read(f)
        if original is None:continue
        versions=[(f,original)]
        for update in updates:
            fp=update/role/'receipt.json'
            if not fp.is_file():continue
            amended=read(fp)
            if amended is None:
                if require_all:raise ValueError('Outstanding follow-up: '+role)
                continue
            if amended['previous_receipt_sha256']!=sha(versions[-1][0].read_bytes()):raise ValueError('Unbound repair')
            versions.append((fp,amended))
        path,r=versions[-1];dst=HERE/'workers'/role;dst.mkdir(parents=True,exist_ok=True)
        for name,want in r['artifacts'].items():
            if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,82}',name) or Path(name).suffix.lower() not in ('.py','.ld','.c','.h','.s','.md','.json','.patch'):
                raise ValueError('Unexpected worker filename')
            data=(path.parent/'proposals'/name).read_bytes()
            if sha(data)!=want:raise ValueError('Proposal digest mismatch')
            out=dst/name
            if out.exists():
                have=sha(out.read_bytes())
                if have==want:continue
                if edits.get(role,{}).get(name)==dict(submitted=want,integrated=have):continue
                if not any(v['artifacts'].get(name)==have for _,v in versions[:-1]):raise ValueError('Unrecognized existing file: '+str(out))
                out.write_bytes(data)
            else:
                with out.open('xb') as fd:fd.write(data)
        result[role]=dict(files=r['artifacts'],integrated_files={n:sha((dst/n).read_bytes()) for n in r['artifacts']},
                         runs=[dict(confirmed_calls=len(v['calls']),receipt_sha256=sha(p.read_bytes()),
                         files=v['artifacts']) for p,v in versions])
    if require_all and len(result)!=12:raise ValueError('Awaiting original submissions')
    return dict(workers=result,model='gpt-6.2-sol',effort='max',endpoint='https://api.openai.com/v1/responses',confirmed_calls=len(ids))


if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('wave',type=Path);a.add_argument('updates',type=Path,nargs='*')
    a.add_argument('--final',action='store_true');o=a.parse_args();r=collect(o.wave,o.updates,o.final)
    if o.final:(HERE/'WORKERS.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
    print('Imported',len(r['workers']),'workers;',r['confirmed_calls'],'confirmed calls')
