"""Reject self-consistently rehashed malformed copies without modifying the live worker."""
import argparse
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from npu_replay_proof import QualificationError
import verify_full as v

RUN='ff3d-full-v3-a'
INPUT='844c70345a11bfda7e36ea866773b7c169f3b4d33544940c178efb25cd25cd9f'
MARK='progress-040.json'


def controls(pin):
    base=v.get(v.r.link.SCRATCH,RUN)
    marker,_=v.read_pinned(base/MARK,pin)
    v.read_pinned(base/'inputs.json',INPUT)
    with (base/'caller-rpc.jsonl').open('rb') as src:
        lines=[]
        for line in src:
            lines.append(line)
            if json.loads(line)['sequence']==marker['sequence']:break
    v.require(hashlib.sha256(b''.join(lines)).hexdigest()==marker['transcript_prefix_sha256'],'Wrong prefix bytes')
    def encode(obj):
        return (json.dumps(obj)+'\n').encode()
    rejected=[]
    with TemporaryDirectory(prefix='ff3d-control-',dir=v.r.link.SCRATCH) as temp:
        d=Path(temp)
        (d/'inputs.json').write_bytes((base/'inputs.json').read_bytes())
        for variant in ('original','broker','boolean-count','duplicate-key','missing-row','pool','false-terminal'):
            rows=list(lines);doc=dict(marker)
            if variant=='broker':
                bad=json.loads(rows[-1]);bad['broker_sha256']='0'*64;rows[-1]=encode(bad)
            elif variant=='boolean-count':
                bad=json.loads(rows[-1]);v.require(bad['memory_counts'][0]==1,'Expected a publication')
                bad['memory_counts'][0]=True;rows[-1]=encode(bad)
            elif variant=='duplicate-key':
                rows[-1]=rows[-1].replace(b'{',b'{"sequence":0,',1)
            elif variant=='missing-row':rows.pop(0)
            elif variant=='pool':doc['complete_pool_sha256']='f'*64
            elif variant=='false-terminal':doc['terminal']=True
            log=b''.join(rows);doc['transcript_prefix_sha256']=hashlib.sha256(log).hexdigest()
            (d/'caller-rpc.jsonl').write_bytes(log);(d/MARK).write_bytes(encode(doc))
            args=SimpleNamespace(run=d.name,marker=MARK,inputs_pin=INPUT,pin=v.digest(d/MARK))
            try:receipt=v.verify(args)
            except QualificationError:
                if variant=='original':raise
                rejected.append(variant)
            else:v.require(variant=='original' and not receipt['complete_positive_profile'],'Verifier accepted '+variant)
    return dict(run=RUN,marker=MARK,source_marker_sha256=pin,rejected=rejected,live_files_modified=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('marker_sha256')
    print(json.dumps(controls(p.parse_args().marker_sha256),indent=2))
