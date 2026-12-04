"""Replay the worker's separate cold observer on the corrected, non-selected primary publication."""
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'workers/09-primary-cold-scope'))
import primary_cold_candidate as c
from primary_cold_runtime import sandbox_run,receipt_cli
from primary_cold_checks import digest,need
import json

PIN='217750e3af23df6bb2f9c1a329c1b5d6c7bcecb38bafeb613ff2aac3ef63c082'
def inner(root):
    raw=(root/c.PAIR_FILE).read_bytes()
    need(digest(raw)==PIN,'Not the corrected primary pair')
    p=json.loads(raw);b=p['build'];r=p['loader']['rows']['candidate']
    c.PAIR=dict(code=b['code'],data_raw=b['data'],data_published=r['runtime_data'])
    c.LINK={k:b[k] for k in ('site','entry','hook','body_bytes','body_sha256')}
    return c.inner(root)

def run(root):
    return sandbox_run(root,__file__,label='primary-cold-corrected',marker=c.MARKER,schema=c.SCHEMA,scope=c.SCOPE,
                       extra_paths=(c.PRIMARY,),required=(c.PAIR_FILE,c.STAGE_PAIR_FILE,c.PRIMARY/'primary_build.py'))

if __name__=='__main__':receipt_cli(__doc__,run,inner,c.compare_candidate_receipt,c.MARKER)
