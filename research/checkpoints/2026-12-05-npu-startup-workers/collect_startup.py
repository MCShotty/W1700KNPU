"""Verify direct API response identities and continuation hashes before admitting the twelve work products."""
import argparse
import json
from pathlib import Path
import sys
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.with_name('2026-12-04-npu-cold-admission')))
import collect


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('waves',nargs='+',type=Path);ap.add_argument('--partial',action='store_true');a=ap.parse_args()
    with patch.object(collect,'HERE',HERE):d=collect.collect(a.waves,not a.partial)
    if not a.partial:(HERE/'WORKERS.json').write_text(json.dumps(d,indent=2,sort_keys=True)+'\n')
    print(len(d['workers']),'finished distinct roles;',d['confirmed_responses'],'direct API responses')
