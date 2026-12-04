"""Independently validate the selected capture against the original full wire transcript."""
import argparse
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'workers/11-owner-evidence'))
from verify_owner_stage import verify

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--wire',required=True,type=Path);p.add_argument('--write',action='store_true')
    a=p.parse_args();reader=HERE.with_name('2026-12-04-rx-reader')
    paths=(HERE/'OWNER_STAGE.json',HERE.with_name('2026-12-04-rx-staging-ingress')/'OWNER.json',
           reader/'READER_BOOT.json',reader/'HART6.json',a.wire)
    out=verify(*(x.read_bytes() for x in paths))
    if out['pins']['checked_transcript_rows']!=339:raise ValueError('Missing selected wire exchanges')
    blob=json.dumps(out,sort_keys=True,indent=2)+'\n';dst=HERE/'OWNER_AUDIT.json'
    if a.write:dst.write_text(blob)
    elif dst.read_bytes()!=blob.encode():raise ValueError('Selected owner evidence differs')
    print('Independent transcript audit:',out['pins']['checked_transcript_rows'],'rows')
