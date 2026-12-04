"""Rebuild the production default in tmpfs and run all linked-image cases against the matching retained selection."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE=Path(__file__).resolve().parent
JOINT=HERE.parent/'2026-12-04-tx7-joint-irq'
i=runpy.run_path(str(JOINT/'inputs.py'))
sys.path.insert(0,str(i['FW']))
from run_pair import cold


def run():
    root=i['ROOT'];ref=i['RAW'];need=i['need'];pin=i['identity']()
    cg=Path('/sys/fs/cgroup')/Path('/proc/self/cgroup').read_text().strip().split('::',1)[1].lstrip('/')
    need(int((cg/'memory.max').read_text())<=384<<20 and (cg/'memory.swap.max').read_text().strip()=='0',
         'Bounded no-swap service required')
    space=Path('/run/user')/str(os.getuid())
    need(subprocess.check_output(['findmnt','-T',space,'-no','FSTYPE'],text=True).strip()=='tmpfs','Need tmpfs')
    old=i['PAIR'].parent/'selected-a/logical/checked-pair'
    past=i['get'](old/'manifest.json')['inputs'];current=i['get'](ref/'manifest.json')['inputs']
    changes=[k for k in sorted(set(past)|set(current)) if past.get(k)!=current.get(k)]
    need(changes==['tools/npu_image.py'] and i['sha'](root/changes[0])==current[changes[0]] and
         all(i['sha'](old/n)==i['sha'](ref/n) for n in ('CODE.bin','DATA.bin')),'Unexpected historical comparator')
    with TemporaryDirectory(dir=space,prefix='w1700k-selected-matrix-') as t:
        shadow=Path(t)/'logical';(shadow/cold.REL).mkdir(parents=True)
        env=['--chdir',root,'/usr/bin/env','-i','LC_ALL=C','HOME=/tmp','PATH=/usr/local/bin:/usr/bin:/bin',
             'PYTHONPATH=tools:tests:tests/npu:.local/npu-reset/python-lib','/usr/bin/python3','-B']
        def box(access):
            return ['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc',
                    '--size',str(80<<20),'--tmpfs','/tmp',access,shadow,cold.LOGICAL,'--ro-bind',cold.ORIG,cold.LOGICAL/cold.REL,
                    '--ro-bind',cold.ORIG,root/'.local/npu-quiescence/firmware',*env]
        pair=cold.LOGICAL/'checked-pair'
        subprocess.run([*box('--bind'),root/'tools/build_npu_pair.py','--output',pair,'--firmware-directory',cold.LOGICAL/cold.REL],
                       check=True,stdout=subprocess.DEVNULL,timeout=450)
        fresh=shadow/'checked-pair';raw={n:i['sha'](fresh/n) for n in ('CODE.bin','DATA.bin','manifest.json')}
        need(list(raw.values())==[pin[k] for k in ('code','data','pair')],'Fresh pair or manifest differs')
        m=i['get'](fresh/'manifest.json')
        for name,symbols in m['symbol_files'].items():
            rel=(root/symbols).relative_to(pair)
            need(i['sha'](fresh/rel)==i['sha'](ref/rel)==m['components'][name]['sha256'],'ELF mismatch: '+name)
        out=subprocess.run([*box('--ro-bind'),root/'tests/npu/test_npu_image.py','--pair',pair,'--compare',ref,'-q'],
                           check=True,capture_output=True,text=True,timeout=480)
        need('Ran 25 tests' in out.stderr and out.stderr.strip().endswith('OK'),'Incomplete image matrix')
        return dict(raw=raw,elfs=len(m['components']),groups=25,skips=0,physical=False,production_changed=False,
                    historical_comparison=dict(raw_equal=True,manifest_equal=False,changed_inputs=changes,
                    old_image_tool=past[changes[0]],selected_image_tool=current[changes[0]]),
                    selected_lock=pin['lock'],test_sha256=i['sha'](root/'tests/npu/test_npu_image.py'))


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    result=run();raw=json.dumps(result,indent=2,sort_keys=True)+'\n';dest=HERE/'SELECTED_MATRIX.json'
    if args.write:dest.write_text(raw)
    else:i['need'](dest.read_bytes()==raw.encode(),'Selected image report differs')
    print(result['elfs'],'ELFs and',result['groups'],'linked-image tests passed')
