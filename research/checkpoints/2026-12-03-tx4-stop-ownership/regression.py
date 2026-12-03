"""Re-run both unchanged standalone matrices after enabling the joint replay."""
import hashlib
import json
from pathlib import Path
import sys

import cases
import lifecycle as l

check=cases.check


def run(out):
    old=l.S/'dec03-e5a5-audit/selected-world/current-pair-a'
    prior=l.S/'dec03-e5a5-tx3'
    selected=json.loads(l.checked(l.RET/'TX4.json','8e916ea9350f082723440e73cc4a34aebf21980483cf5db29d471db6f5fa8b86'))['return_matrix']
    previous=json.loads(l.checked(l.RET/'BASELINE.json','266424e7c3faf83fb1f30cb79055d8f7f6e0aabad4e7e4ece3b17c5a49a51f30'))
    pin=json.loads(l.checked(l.ROOT/'firmware/source-lock.json',l.LOCK))['checked_npu_pair']
    results={}
    for label,pair,project,kw,golden in (
        ('tx3',old/'logical/checked-pair',prior,{},previous),
        ('tx4',l.PAIR,l.ROOT,dict(firmware=(pin['code'],pin['data']),lock_pin=l.LOCK,
          manifest_pin=json.loads((l.RET/'RESET.json').read_bytes())['selected_manifest'],retry=True),selected)):
        r=check.verify(pair,cases.KBUILD,cases.RADIO,project=project,originals=old/'originals',**kw)
        need=json.loads(json.dumps(r))
        l.require(need==golden,'Standalone matrix changed: '+label)
        results[label]=dict(rows=len(r['rows']),normalized_sha256=hashlib.sha256(
            json.dumps(need,sort_keys=True,separators=(',',':')).encode()).hexdigest())
        print(label,'entire matrix unchanged',results[label],flush=True)
    with (out/'standalone.json').open('x') as f:json.dump(results,f,indent=2);f.write('\n')


if __name__=='__main__':run(Path(sys.argv[1]).resolve(strict=True))
