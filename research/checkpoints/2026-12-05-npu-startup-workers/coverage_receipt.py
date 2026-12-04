"""Run the independent coverage map against actual checkpoint sources, including refusal of a full-port claim."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE/'workers/12-source-coverage-map'))
import source_coverage as cov


def run():
    source=cov.load(ROOT);report=cov.audit(source)
    try:cov.audit(source,require_full=True)
    except cov.IncompleteClaim:pass
    else:raise ValueError('Full-port claim accepted')
    if report['fully_reconstructed'] or report['exclusive_bytes']['linked_owned_union']!=734:raise ValueError('Scope changed')
    return dict(report=report,receipts={k:sha256((ROOT/p).read_bytes()).hexdigest() for k,p in cov.PATHS.items()},
                full_claim_refused=True,hardware=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args()
    r=run();data=json.dumps(r,sort_keys=True,indent=2)+'\n';out=HERE/'COVERAGE.json'
    if a.write:out.write_text(data)
    elif out.read_bytes()!=data.encode():raise ValueError('Different coverage audit')
    print('Verified 734 distinct bytes for this specific overlay and detour, not a whole-firmware percentage.')
