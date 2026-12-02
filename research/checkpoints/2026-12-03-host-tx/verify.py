"""Check the newly linked producer against the two actual firmware instruction sets, offline."""
import json
from pathlib import Path
import resource
import subprocess
import sys

from qualify import AREA, ROOT, SCRATCH, LOCK, admit, digest, need
from wire import compiled_writer, stock, firmware
from enqueue import run

def verify():
    budget = admit()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    mt = AREA / 'radio-b/mt76'
    build = json.loads((AREA / 'module-result.json').read_bytes())
    need(build['lock'] == LOCK and all(digest(mt / n) == pin for n, pin in build['products'].items()),
         'The compiled modules no longer match the producer')
    p = SCRATCH / 'dec03-e5a5-audit/selected-world/current-pair-a'
    captures, host = compiled_writer(mt / 'mt76.ko')
    wire = firmware(p / 'logical/checked-pair', p / 'originals/en7581_MT7996_npu_rv32.bin', captures)
    host_c = run(mt, AREA)
    compact = dict(stock=stock(), compiled_host=host, firmware=wire, host_c=host_c,
                   source_lock_sha256=LOCK, compiled_modules=build['products'], hardware=False)
    (ROOT / '.migration').mkdir(exist_ok=True)
    rel = '.migration/tx1-source-export.json'
    subprocess.run([sys.executable, '-B', ROOT / 'tools/migration/verify_source_export.py',
                    '--output', ROOT / rel], cwd=ROOT, check=True)
    compact['export'] = json.loads((ROOT / rel).read_bytes())
    compact['budget'] = budget
    with (AREA / 'qualification.json').open('x') as f:
        print(json.dumps(compact, indent=2), file=f)
    print('TX qualification:', digest(AREA / 'qualification.json'), host_c['actual'], flush=True)


if __name__ == '__main__':
    verify()
