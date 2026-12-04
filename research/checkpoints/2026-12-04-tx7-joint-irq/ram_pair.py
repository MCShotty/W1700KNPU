"""Repeat the selected pair build and actual C loader without writing new binaries to a volume."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent;i=runpy.run_path(str(HERE/'inputs.py'));ROOT=i['ROOT'];FW=i['FW']
sys.path.insert(0,str(FW));import run_pair as pair


def run():
    cg=Path('/sys/fs/cgroup')/Path('/proc/self/cgroup').read_text().strip().split('::',1)[1].lstrip('/')
    i['need'](int((cg/'memory.max').read_text())<=384<<20 and (cg/'memory.swap.max').read_text().strip()=='0',
              'Use a bounded memory-only service')
    avail=int(next(s.split()[1] for s in Path('/proc/meminfo').read_text().splitlines() if s.startswith('MemAvailable:')))*1024
    out=Path('/run/user')/str(os.getuid());i['need'](avail>3<<30 and subprocess.check_output(
        ['findmnt','-T',out,'-no','FSTYPE'],text=True).strip()=='tmpfs','Insufficient RAM or wrong temp filesystem')
    identity=i['identity']();selected=i['PAIR'];cold=pair.cold;lock=ROOT/'firmware/source-lock.json'
    i['need'](i['sha'](lock)==identity['lock'],'Working-tree source lock differs from selected build lock')
    common=['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc','--size',str(80<<20),'--tmpfs','/tmp']
    env=['--chdir',ROOT,'/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/local/bin:/usr/bin:/bin',
         'PYTHONDONTWRITEBYTECODE=1','PYTHONPATH='+':'.join(str(ROOT/x) for x in ('tools','tests','tests/npu','.local/npu-reset/python-lib')),
         '/usr/bin/python3','-B']
    with tempfile.TemporaryDirectory(dir=out) as scratch:
        tmp=Path(scratch);shadow=tmp/'logical';pub=tmp/'publication';pub.mkdir();(shadow/cold.REL).mkdir(parents=True)
        def args(bind):
            return [*common,bind,shadow,cold.LOGICAL,'--ro-bind',cold.ORIG,cold.LOGICAL/cold.REL,
                    '--ro-bind',cold.ORIG,ROOT/'.local/npu-quiescence/firmware']
        subprocess.run([*args('--bind'),*env,ROOT/'tools/build_npu_pair.py','--output',cold.LOGICAL/'checked-pair',
                        '--firmware-directory',cold.LOGICAL/cold.REL],check=True,timeout=450,stdout=subprocess.DEVNULL)
        built=shadow/'checked-pair';raw={n:i['sha'](built/n) for n in ('CODE.bin','DATA.bin','manifest.json')}
        i['need'](list(raw.values())==[identity[k] for k in ('code','data','pair')],'RAM rebuild differs')
        manifest=i['get'](built/'manifest.json')
        for name,path in manifest['symbol_files'].items():
            rel=(ROOT/path).relative_to(cold.LOGICAL/'checked-pair')
            i['need'](i['sha'](built/rel)==manifest['components'][name]['sha256'],'Different built ELF: '+name)
        subprocess.run([*args('--ro-bind'),'--size',str(224<<20),'--tmpfs',cold.HISTORY,'--bind',pub,selected/'publication',
                        *env,FW/'run_pair.py','inner-loader',selected.name],check=True,timeout=590,stdout=subprocess.DEVNULL)
        doc=i['get'](pub/'result.json');mixed=i['get'](pub/'mixed.json');files=('result.json','mixed.json','nominal/CODE-copied.bin','nominal/DATA-published.bin')
        pins={n:i['sha'](pub/n) for n in files}
        i['need'](all(v==i['sha'](selected/'publication'/n) for n,v in pins.items()) and pins['result.json']==identity['loader'] and
                  len(doc['cases'])==60 and len(doc['rejected_mutants'])==8 and all(x['result']==-22 and not x['copies'] for x in mixed.values()),
                  'Different C loader output or negative controls')
        i['need'](i['sha'](lock)==identity['lock'],'Source lock changed during RAM reproduction')
        return dict(raw=raw,publication=pins,cases=len(doc['cases']),rejected_mutants=len(doc['rejected_mutants']),
                    cross_pairs={n:v['result'] for n,v in mixed.items()},elfs=len(manifest['components']),
                    tmpfs_only=True,source_lock=identity['lock'],physical=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');a=ap.parse_args();data=json.dumps(run(),sort_keys=True,indent=2)+'\n'
    if a.write:(HERE/'REBUILT.json').write_text(data)
    else:print(data,end='')
