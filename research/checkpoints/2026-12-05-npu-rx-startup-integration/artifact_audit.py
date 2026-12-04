"""Rebuild both candidate links and exercise independent verifiers against reviewed, allowlisted local artifacts."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import startup_pair as build
from startup_pair import HERE,ROOT,CACHE,LEAVES,views,get,sha,digest,need,cold

OUT=CACHE.with_name('w1700k-rx-audit-source-20')
def independent(n):
    p,=(HERE/'workers').glob(n+'-*');sys.path.insert(0,str(p))


def export(folder):
    final=get(HERE/'PAIR.json')['build'];draft=get(HERE/'DRAFT_PAIR.json')['build'];pins={
        'draft.elf':draft['elf'],'draft.code':draft['code'],'final.elf':final['elf'],
        'parent.data':final['parent_data'],'final.data':final['raw_data']}
    if not folder.exists():
        with TemporaryDirectory(dir='/dev/shm') as td:
            tmp=Path(td);a=tmp/'final';b=tmp/'draft';a.mkdir();b.mkdir()
            _,parent,child,mc=build.build(a);_,_,rc,md=build.build(b,True)
            need(mc==final and all(md[k]==draft[k] for k in ('elf','code','raw_data','linker','symbols','calls','sections')),
                 'Rebuilt final or rejected layout differs')
            files={'draft.elf':(b/'compile-a/startup.elf').read_bytes(),'draft.code':rc[0],'final.elf':(a/'compile-a/startup.elf').read_bytes(),
                   'parent.data':parent[1],'final.data':child[1]}
            need({k:digest(v) for k,v in files.items()}==pins,'Raw evidence export differs')
            folder.mkdir(mode=0o700,exist_ok=False)
            for k,v in files.items():
                with (folder/k).open('xb') as fd:fd.write(v)
    need({k:sha(folder/k) for k in pins}==pins,'Different retained evidence bytes')
    return {k:(folder/k).read_bytes() for k in pins}


def run():
    independent('03');import six_call_audit as v
    independent('07');import verify_ppe_ingress as ppe
    files=export(OUT);vws=views();raw=cold.parent.i['RAW'];m=raw/'manifest.json';p=HERE/'PAIR.json'
    args=dict(parent_code=vws['prior'][0],parent_raw_data=files['parent.data'],child_code=vws['startup'][0],
              child_raw_data=files['final.data'],elf=files['final.elf'],selected_manifest=m.read_bytes(),
              receipt=p.read_bytes(),previous_receipt=(LEAVES/'PAIR.json').read_bytes(),loader_views=vws)
    check=v.verify_final(**args);denied=[]
    for field,wrong in [('elf',files['draft.elf']),('child_code',files['draft.code']),('receipt',(HERE/'DRAFT_PAIR.json').read_bytes()),
                        ('child_raw_data',vws['startup'][1]),('parent_raw_data',vws['prior'][1])]:
        try:v.verify_final(**dict(args,**{field:wrong}))
        except v.VerificationError:denied.append(field)
        else:raise ValueError('Independent verifier accepted '+field)
    stock=cold.parent.cold.ORIG;r=(stock/'en7581_MT7996_npu_rv32.bin').read_bytes();d=(stock/'en7581_MT7996_npu_data.bin').read_bytes()
    comp={}
    for role,image,data in [(ppe.TX7_ROLE,(raw/'CODE.bin').read_bytes(),(raw/'DATA.bin').read_bytes()),
                            (ppe.STARTUP_ROLE if hasattr(ppe,'STARTUP_ROLE') else next(k for k,b in ppe.PAIR_PINS.items() if b[0]==digest(vws['startup'][0])),vws['startup'][0],files['final.data'])]:
        comp[role]=ppe.compare_raw(r,d,image,data,role)
    return dict(pair=sha(p),rejected=sha(HERE/'DRAFT_PAIR.json'),raw_link=check,wrong_inputs=denied,ppe=comp,
                production_selected=False,physical=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');ap.add_argument('--export-only',action='store_true');a=ap.parse_args()
    if a.export_only:print('Verified',len(export(OUT)),'private local artifacts');raise SystemExit
    r=run();s=json.dumps(r,sort_keys=True,indent=2)+'\n';p=HERE/'ARTIFACT_AUDIT.json'
    if a.write:p.write_text(s)
    else:need(p.read_bytes()==s.encode(),'Different static evidence')
    print('Independent final, rejected draft, loader views and PPE cohorts verified')
