"""Prepare and compile the tx3 source; all precursor job inputs remain read-only."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / '2026-12-03-host-tx'))
import qualify
from world_inputs import save, need, digest

LOCK = '0bc1bb2f7b2e4914fe4ce8a01b2f66f92272a6640272872e32b4e2f3c0b79f8e'
CONFIG = 'cd3b6880b61e9ed9cc733d460725270a46ce24d0c363122198c7a72432583944'
LINK = 'dec03-e5a5-tx3'
AREA = qualify.SCRATCH / (LINK + '-audit')


def readback():
    root = qualify.ROOT
    file = root / 'firmware/source-lock.json'
    need(digest(file)==LOCK, 'Wrong project lock')
    lock = json.loads(file.read_bytes()); tree = root / lock['build_directory']
    need(digest(tree/'.config') == digest(root/'firmware/build.config') == CONFIG, 'Config drift')
    refs = {}
    for name, row in [('openwrt', lock['openwrt']), *lock['feeds'].items()]:
        repo = tree if name == 'openwrt' else tree/'feeds'/name
        refs[name] = qualify.out('git','--no-optional-locks','-C',repo,'rev-parse','HEAD')
        need(refs[name] == row.get('base', row.get('commit')), 'Wrong checkout: '+name)
    counts = {}
    for name, repo in [('openwrt',tree), ('luci',tree/'feeds/luci')]:
        for row in lock[name]['changed_files']:
            p = repo / row['path']
            need(digest(p) == row['sha256'] and p.stat().st_mode & 0o777 == int(row['mode'],8),
                 'Prepared file drift: '+row['path'])
        counts[name] = len(lock[name]['changed_files'])
    return dict(lock=LOCK, config=CONFIG, refs=refs, exports=counts)

if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('phase', choices=('prepare', 'radio', 'both'))
    phase = cli.parse_args().phase
    need(qualify.ROOT == qualify.SCRATCH / LINK, 'Run in the tx3 linked project')
    for name in (('prepare','radio') if phase == 'both' else (phase,)):
        if name == 'prepare':
            record = qualify.prepare(linked=LINK, pin=LOCK, area=AREA)
            need(record['lock'] == LOCK and record['config'] == CONFIG, 'Wrong source or config')
        else:
            save(AREA / 'prepared-readback.json',readback())
            record = qualify.module(pin=LOCK, run=AREA / 'radio',
                                    expected_changes=('dma.c','mt76.h','mt7996/mac.c','npu.c'))
        file = AREA / (name + '-result.json')
        save(file,record)
        print(name, digest(file), flush=True)
