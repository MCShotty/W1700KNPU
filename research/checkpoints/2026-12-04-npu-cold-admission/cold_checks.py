"""Bind worker experiments to the exact raw parent and actual checked loader publications."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from cold_build import HERE,PRIMARY,ROOT,parent,image,need,sha,digest,get,build
from primary_views import inputs as primary_inputs

for role in sorted((HERE/'workers').iterdir()):sys.path.insert(0,str(role))
MANIFEST='52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54'


def raw(a):
    from verify_cold_delta import verify
    with TemporaryDirectory(dir='/dev/shm') as td:
        d=Path(td);_,prior,new,m=build(d)
        return verify(prior,new,d/'cold.elf',parent.i['RAW']/'manifest.json',expected_manifest_sha256=MANIFEST,
                      expected_elf_sha256=m['elf'])


def prefix(a):
    from prefix_images import load_images
    from prefix_rv32 import CASES,run_guest,helper_s0_delta
    imgs=load_images(HERE,a.primary,data_base=image.SRAM);rows={}
    for name,case in CASES.items():
        snapshots=[run_guest(case,img) for img in imgs]
        need(snapshots[0]['events']==snapshots[1]['events']==snapshots[2]['events'] and
             not helper_s0_delta(snapshots[1],snapshots[2]),'Different prefix helper actions/raw s0: '+name)
        rows[name]=[]
        for t in snapshots:
            ins=t.pop('instructions')
            t['instruction_count']=len(ins)
            t['instructions_sha256']=digest(json.dumps(ins,sort_keys=True,separators=(',',':')).encode())
            rows[name].append(t)
    return dict(cases=rows,stop_before_gate_body=True,scripted_prefix_helpers=True)


def selection(a):
    from selected_gate_audit import audit
    p=parent.i['RAW']/'manifest.json';need(sha(p)==MANIFEST,'Changed selector manifest')
    return audit(primary_inputs(a.primary),get(p),(p.parent/'cold-ring-gate.elf').read_bytes())


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('mode',choices=('raw','prefix','selection'),nargs='+');ap.add_argument('--primary')
    ap.add_argument('--write',action='store_true');a=ap.parse_args();bad=[]
    for name in a.mode:
        try:
            report=dict(pair=sha(HERE/'COLD_PAIR.json'),evidence={'raw':raw,'prefix':prefix,'selection':selection}[name](a),
                        installed=False,physical=False)
            s=json.dumps(report,sort_keys=True,indent=2)+'\n';p=HERE/(name.upper()+'.json')
            if a.write:p.write_text(s)
            else:need(p.read_bytes()==s.encode(),'Evidence changed: '+name)
            print(name,'passed',flush=True)
        except Exception as exc:
            import traceback
            traceback.print_exc();bad.append(name)
    if bad:raise SystemExit('Failed: '+','.join(bad))
