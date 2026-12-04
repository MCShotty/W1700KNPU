"""Run the independent linked-call verifier on the real raw and loader-provisioned pairs."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
HERE=Path(__file__).resolve().parent
LEAVES=HERE.with_name('2026-12-05-cold-init-leaves');sys.path.insert(0,str(LEAVES))
import leaf_pair
from leaf_machine import COLD,need,get,sha
from cold_views import inputs as prefix_inputs
sys.path.insert(0,str(HERE/'workers/10-linked-call-proof'))
from linked_call_proof import Inputs,verify,VerificationError


def run(cache):
    _,pview=prefix_inputs(cache)
    with TemporaryDirectory(dir='/dev/shm') as td:
        p=Path(td);a=p/'build';a.mkdir();_,prefix,child,meta=leaf_pair.build(a)
        b=p/'publication';b.mkdir();(_,lview),receipt=leaf_pair.publish(b)
    need(receipt==get(LEAVES/'PAIR.json') and receipt['build']==meta and pview[0]==prefix[0] and child[0]==lview[0],'Build/loader mismatch')
    manifest=leaf_pair.cold.parent.i['RAW']/'manifest.json'
    v=Inputs(prefix[0],child[0],prefix[1],child[1],manifest.read_bytes(),pview[1],lview[1])
    report=verify(v);controls=[]
    from dataclasses import replace
    for field,wrong in [('prefix_raw_data',pview[1]),('leaf_raw_data',lview[1]),('leaf_code',prefix[0]),
                        ('prefix_published_data',lview[1]),('leaf_published_data',None)]:
        try:verify(replace(v,**{field:wrong}))
        except VerificationError:controls.append(field)
        else:raise ValueError('Wrong view accepted: '+field)
    return dict(prefix=sha(COLD/'COLD_PAIR.json'),leaf=sha(LEAVES/'PAIR.json'),checked=report,wrong_view_refusals=controls,physical=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--cache');p.add_argument('--write',action='store_true');a=p.parse_args()
    r=run(a.cache);txt=json.dumps(r,sort_keys=True,indent=2)+'\n';out=HERE/'ACTUAL_LINK.json'
    if a.write:out.write_text(txt)
    else:need(out.read_bytes()==txt.encode(),'Different independent linked-image proof')
    print('Independent worker verifier matched both raw pairs and both actual loader publications')
