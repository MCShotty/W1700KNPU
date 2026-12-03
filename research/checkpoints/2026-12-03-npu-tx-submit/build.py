"""Fresh tx2 source and cross-built radio modules; tx1 and its live world are read-only."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / '2026-12-03-host-tx'))
import qualify
from world_inputs import save, need, digest

LOCK = 'aff61b86f486b6adbbf9de4cd6203e7df56f5e529ae44809c3ecb5ab192842e7'
CONFIG = '298434508802f21384e9f2f94f9f4cd3dad7d89c2234d2cbc6d983979ec1bd15'
LINK = 'dec03-e5a5-tx2'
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
    need(qualify.ROOT == qualify.SCRATCH / LINK, 'Run in the tx2 linked project')
    for name in (('prepare','radio') if phase == 'both' else (phase,)):
        if name == 'prepare':
            record = qualify.prepare(linked=LINK, pin=LOCK, area=AREA)
            need(record['lock'] == LOCK and record['config'] == CONFIG, 'Wrong source or config')
        else:
            save(AREA / 'prepared-readback.json',readback())
            record = qualify.module(pin=LOCK, run=AREA / 'radio')
        file = AREA / (name + '-result.json')
        save(file,record)
        print(name, digest(file), flush=True)
