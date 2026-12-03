"""Qualify two independent resets, one live allocation refusal and non-live controls."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(ok, why):
    if not ok: raise ValueError(why)


def summary(d):
    return {k:d[k] for k in ('mode','firmware_status','windows','wires','elapsed_polls','hardware','real_irqs','tx0')}


def qualify(first, second, failure, output):
    from joined import LOADER, MANIFEST, SELECTED_LOCK, run
    from pci_owner import MODULES, suite
    files = [p/'proof/result.json' for p in (first,second,failure)]
    rows = [json.loads(f.read_bytes()) for f in files]
    prefixes = [p/'proof/prefix.json' for p in (first,second,failure)]
    require(len(set(map(digest,prefixes))) == 1 and len({p.resolve() for p in files}) == 3,
            'Independent runs must use an identical native wire prefix')
    for d in rows:
        require((d['selected_lock'],d['manifest'],d['loader']) == (SELECTED_LOCK,MANIFEST,LOADER) and
                d['mode'] == 'reset-to-pci-owner' and not d['hardware'] and not d['real_irqs'] and
                d['firmware_status'] == [255] and d['wires'] == 12 and d['elapsed_polls'] == 1,
                'Not the selected live PCI owner')
    for r in rows[1:]:
        require(r['parked'] == [1]*8 and r['drain_state'] == [0]*13 and
                r['rv_pc'] == 0x840474de, 'Coordinator left the quiescent boundary')
    require(summary(rows[0]) == summary(rows[1]) and rows[1]['tx0']['shared_canary'] is True and
            rows[1]['pci']['boundary'] == 'tx0-installed' and rows[1]['pci']['return_code'] is None,
            'No independent matching positive run')
    require(rows[2]['pci']['boundary'] == 'tx0-failed' and rows[2]['windows'] == [0]*6 and
            rows[2]['tx0']['fault'] == 'descriptor' and rows[2]['tx0']['native_error'] == -12,
            'The live refusal exposed a ring or did not stop at the native return')
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        suite(tmp/'early.json')
        early = json.loads((tmp/'early.json').read_bytes())
        controls = {}
        for fault in ('object','entry','descriptor'):
            run(tmp,'tx0-failed',prefixes[1],fault)
            row = json.loads((tmp/'result.json').read_bytes())
            require(row['mode'] == 'diagnostic-wire-prefix' and row['firmware_status'] is None,
                    'A diagnostic control tried to claim a live firmware result')
            controls[fault] = row['tx0']
        require(controls['descriptor'] == rows[2]['tx0'], 'Live and diagnostic refusals differ')
    evidence = dict(modules={p.name:pin for p,pin,*_ in MODULES},selected_lock=SELECTED_LOCK,
                    loader=LOADER,manifest=MANIFEST,linked_driver_exports=early['linked_driver_exports'],
                    immutable_prefix_sha256=digest(prefixes[0]),repeat_and_failure=[
                        dict(run=p.name,result_sha256=digest(f),inputs_sha256=digest(p/'inputs.json'))
                        for p,f in zip((first,second,failure),files)],
                    pci_cases={k:dict(rc=v['return_code'],boundary=v['boundary'],events=v['events'])
                               for k,v in early['cases'].items()},
                    positive=summary(rows[1]),positive_order=rows[1]['pci']['events'],
                    failure=summary(rows[2]),diagnostic_allocation_refusals=controls,
                    parked=rows[1]['parked'],drain_state=rows[1]['drain_state'],rv_pc=rows[1]['rv_pc'],
                    physical_board=False,radio_mcu=False,tx1=False,physical_packet=False)
    with output.open('x') as f:
        json.dump(evidence,f,indent=2); f.write('\n')


if __name__ == '__main__':
    p=argparse.ArgumentParser();p.add_argument('first',type=Path);p.add_argument('second',type=Path)
    p.add_argument('failure',type=Path);p.add_argument('output',type=Path)
    args=p.parse_args();qualify(args.first,args.second,args.failure,args.output)
