"""Check successor build settings and the module postflight on known standalone products, not a FIT."""
import json
from pathlib import Path
import subprocess
import sys

from build import AREA,HERE,LOCK,qualify
from dispatch import radio_cases
from world_inputs import digest,need,save

if __name__=='__main__':
    budget=qualify.admit()
    p=Path(sys.executable)
    subprocess.run([p,'-B',HERE/'dispatch.py','--probe','--attempt','b'],check=True)
    probe=AREA/'world-probe-b/dispatch/probe.json'
    settings=json.loads(probe.read_bytes())
    need(settings['lock']==LOCK and settings['make']['package_prereq']=='passed','Wrong clean world preflight')
    rec=json.loads((AREA/'radio-result.json').read_bytes())
    pair=qualify.SCRATCH/'dec03-e5a5-audit/selected-world/current-pair-a/logical/checked-pair'
    pins={n:rec['products'][n] for n in ('mt76.ko','mt7996/mt7996e.ko')}
    tested=radio_cases(AREA/'radio/mt76',pins,pair)
    bypass=HERE.parent/'2026-12-02-upstream-band-bypass/verify_bypass.py'
    checks=subprocess.check_output([p,'-B',bypass,AREA/'radio/mt76'],text=True)
    # This service has a 384 MiB cap. It cannot admit a 1536 MiB compiler, even if the parent exits.
    denial=subprocess.run([p,'-B',HERE/'dispatch.py','--world','--attempt','a'],capture_output=True,text=True)
    need(denial.returncode!=0 and not (AREA/'world-a').exists() and
         ('Predecessor world still active' in denial.stderr or 'Unknown worker limits' in denial.stderr),
         'Competing compiler not refused')
    save(AREA/'world-ready.json',dict(lock=LOCK,probe_sha256=digest(probe),namespace=settings['namespace'],
         make=settings['make'],postflight_on_standalone=tested,competing_compile_refused=True,
         forwarding=json.loads(checks),full_world=False,hardware=False))
    print('Verified successor preflight',digest(AREA/'world-ready.json'))
