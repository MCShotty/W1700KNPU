"""Admit and freeze one reset-to-DMA run. The emulators have no network or physical devices."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
S=ROOT/'.local/npu-build-scratch/native-c2'; AREA=S/'dec03-tx6-pci-dma'
PCI=HERE.parent/'2026-12-03-tx6-pci-ownership'
PATH='/usr/local/bin:/usr/bin:/bin'
DATA=HERE.parent/'2026-12-03-cold-probe'


def launch(label, args=()):
    if not re.fullmatch('[a-z][a-z0-9-]{0,24}',label):raise ValueError('Invalid run label')
    opt=list(args); parent=opt[:1]==['--parent']
    reply=len(opt)==2 and opt[0]=='--response' and opt[1] in (
        'accepted','stale-then-accepted','short-then-accepted','already-loaded','denied',
        'patch-release','patch-release-denied')
    if not reply and (opt[1:] if parent else opt) not in ([],['--starve','zero'],['--starve','partial'],['--stop','mcu-wait']):
        raise ValueError('Unrecognized live run; diagnostic transcripts are not admissible')
    sys.path.insert(0,str(ROOT/'tools'))
    import npu_successor_replay as replay
    replay.scratch_mount()
    os.umask(0o077)
    extra=HERE.parent/'2026-12-03-tx6p1-radio-response'
    area=ROOT/'.local/maintenance-disk-20261203/radio-response-runs' if reply else AREA
    if area.resolve()!=area or (reply and shutil.disk_usage('/mnt/d').free <= (16<<30)+(8<<20)):
        raise ValueError('Unapproved output filesystem or insufficient reserve')
    area.mkdir(exist_ok=True)
    out=area/label;out.mkdir();proof=out/'proof';proof.mkdir();frozen=out/'inputs';frozen.mkdir()
    pins=json.loads((DATA/'HARNESS.json').read_text())
    sources=[*HERE.glob('*.py'),PCI/'pci_owner.py',PCI/'native_link.py',PCI/'joined.py',
             ROOT/'tests/npu/verify_coherent_budget.py',HERE.parent/'2026-12-03-r38728-live-owner/ring_contract.py']
    if reply:sources.extend(extra.glob('*.py'))
    for f in sources:pins[str(f.relative_to(ROOT))]=hashlib.sha256(f.read_bytes()).hexdigest()
    binds=[]
    for name,pin in pins.items():
        f=ROOT/name;data=f.read_bytes()
        if hashlib.sha256(data).hexdigest()!=pin:raise ValueError('Source drift: '+name)
        d=frozen/pin
        if not d.exists():d.write_bytes(data);d.chmod(0o444)
        binds+=['--ro-bind',d,f]
    (out/'inputs.json').write_text(json.dumps(pins,sort_keys=True,indent=2)+'\n')
    logical=S/'openwrt-upgrade-20261202'
    pair=S/'dec03-r38728-cold-probe/pair-main-a/logical'
    priv=S/'dec03-e5a5-audit/selected-world/current-pair-a/originals'
    py=':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    subprocess.run(['systemd-run','--user','--wait','--service-type=exec','--unit=w1700k-tx4-joint-dma-'+label,
        '-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=192M','-p','MemorySwapMax=0',
        '-p','RuntimeMaxSec=1500','-p','UMask=0077','-p','StandardOutput=file:'+str(out/'run.log'),
        '-p','StandardError=inherit','--working-directory='+str(ROOT),'--setenv=WSL_DISTRO_NAME',
        '--setenv=WSL_INTEROP','--setenv=PATH='+PATH+':/mnt/c/Windows/System32/WindowsPowerShell/v1.0',
        '/usr/bin/taskset','-c','1','/usr/bin/python3','-B',HERE.parent/'2026-12-03-tx4-stop-ownership/admit.py',
        '/usr/bin/bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc',
        '--tmpfs','/tmp','--ro-bind',pair,logical,'--ro-bind',priv,logical/'official/extracted/lib/firmware/airoha',
        '--ro-bind',priv,ROOT/'.local/npu-quiescence/firmware',*binds,'--bind',proof,proof,'--chdir',ROOT,
        '/usr/bin/env','-i','HOME=/tmp','PATH='+PATH,'LC_ALL=C','PYTHONDONTWRITEBYTECODE=1',
        'PYTHONPATH='+py,'NPU_EMULATION_TIMEOUT_US=120000000','/usr/bin/python3','-B',
        extra/'receive.py' if reply else HERE/'run.py',proof,*args],check=True)
    if not (proof/'result.json').is_file():raise ValueError('No terminal result')


if __name__=='__main__':
    launch(sys.argv[1],sys.argv[2:])
