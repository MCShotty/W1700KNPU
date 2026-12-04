"""Check direct API submission lineage before copying any small textual deliverable."""
import argparse
import json
from pathlib import Path
import sys
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.with_name('2026-12-04-npu-cold-admission')))
import collect

ROLES=('01-l2-init','02-table-init','03-aux-ring-init','04-leaf-oracle')
INTERRUPTED='5e7018b7fdf2bc2c63efb3446cff2b5f062cfba55053e613ea70e893128b2ff9'


def main():
    p=argparse.ArgumentParser();p.add_argument('waves',nargs='+',type=Path);args=p.parse_args()
    for w in args.waves:
        if not (w/'roster.json').exists():
            if w!=args.waves[0] or collect.sha((w/ROLES[-1]/'receipt.json').read_bytes())!=INTERRUPTED:
                raise ValueError('Missing terminal roster without the observed worker interruption')
            continue
        roster=json.loads((w/'roster.json').read_bytes())
        if not set(roster)<=set(ROLES):raise ValueError('Unknown direct API role')
    with patch.object(collect,'HERE',HERE):result=collect.collect(args.waves,False,interrupted=(INTERRUPTED,))
    if set(result['workers'])!=set(ROLES):raise ValueError('Not every leaf or oracle worker finished')
    (HERE/'WORKERS.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print('Four verified direct API worker submissions;',result['confirmed_responses'],'responses')


if __name__=='__main__':main()
