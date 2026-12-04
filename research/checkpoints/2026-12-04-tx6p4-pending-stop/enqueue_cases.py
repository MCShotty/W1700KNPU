"""Compare complete r6/r7 host enqueues, including the last slot in both TX rings."""
import argparse
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import tempfile
from r6_cohort import AREA,HERE,R6,modules,need

spec=importlib.util.spec_from_file_location('tx_submit_host',HERE.parent/'2026-12-03-npu-tx-submit/host.py')
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
INNER='__mt76_dma_tx_queue_skb'


def run():
    selected=modules(True);base,pin,*_=selected[0];info=json.loads((AREA/'publish-core-a/core.json').read_bytes())
    need(info['parent']==pin,'Wrong original queue owner')
    cases=[(group,length,mac,checked,coherent) for group in (0,1)
           for length,mac,checked,coherent in [(96,False,True,True),(1500,False,True,False),
              (4096,False,True,True),(7935,False,True,False),(33,True,True,True),
              (96,False,False,True)]]
    out={}
    for part,path,key,extra in [('parent',base,pin,()),('candidate',AREA/'publish-core-a/mt76.ko',info['module'],(INNER,))]:
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp);(p/'mt7996').mkdir();(p/'mt76.ko').symlink_to(path)
            (p/'mt7996/mt7996e.ko').symlink_to(AREA/'radio-hold-b/mt7996e.ko')
            imgs=host.modules(p,{'mt76.ko':key,'mt7996/mt7996e.ko':R6},extra_core=extra)
            rows=[]
            for group,length,mac,checked,coherent in cases:
                desc,row=host.enqueue(imgs,npu=True,group=group,length=length,token=8192 if checked else 257,
                    fixed=True,mapping_owner=True,mac=mac,checked=checked,coherent=coherent)
                if extra:
                    need(row['call_chain'][1]==INNER,'Did not execute candidate wrapper and body')
                    row['call_chain'].remove(INNER)
                rows.append(dict(**row,checked=checked,descriptor=sha256(desc).hexdigest(),slot=(1023,511)[group],head_after=0))
            out[part]=rows
    need(out['parent']==out['candidate'],'Active host enqueue changed')
    return dict(parent=pin,candidate=info['module'],radio=R6,identical=True,candidate_body=INNER,
                host_fixture=True,modeled_idr=True,physical=False,rows=out['candidate'])


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');a=ap.parse_args()
    s=json.dumps(run(),indent=2,sort_keys=True)+'\n'
    if a.write:(HERE/'ENQUEUES.json').write_text(s)
    else:print(s,end='')
