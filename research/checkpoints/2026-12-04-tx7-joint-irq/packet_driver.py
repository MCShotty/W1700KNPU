"""Load exactly the isolated packet instrumentation sealed for this trial revision."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys

REVISION = 1


def exercise(s):
    base=s.trial/f'packet-suite-{REVISION:02d}';marker=base.with_suffix('.json');pins=json.loads(marker.read_bytes())
    if set(pins)!={'probe.py','irq_window.py','burst.py'} or any(sha256((base/n).read_bytes()).hexdigest()!=v for n,v in pins.items()):
        raise ValueError('Changed sealed TX7 observation code')
    (s.out/'suite.json').write_text(json.dumps(dict(revision=REVISION,files=pins),sort_keys=True)+'\n')
    sys.path.insert(0,str(base))
    runpy.run_path(str(base/'probe.py'))['exercise'](s)
