"""Admit one small offline guest alongside the already bounded producers."""
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'2026-12-03-host-tx'))
import qualify as q

CAP=192<<20
UNITS={'w1700k-tx4-world-a.service':1536<<20,'w1700k-e5a5-full-raw-a.service':384<<20}


def main():
    group=Path('/proc/self/cgroup').read_text().strip().split('::',1)[1]
    q.need(Path(group).name.startswith('w1700k-tx4-joint-') and os.getpriority(os.PRIO_PROCESS,0)>=19,
           'Not the low-priority probe')
    lock=q.SCRATCH/'dec03-tx4-stop-ownership/guest.lock'
    fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    q.floors(128<<20)
    end=time.monotonic()+420
    while True:
        pending={'guest':q.growth(group,CAP)}
        for unit,cap in UNITS.items():
            fields=dict(line.split('=',1) for line in q.out('systemctl','--user','show',unit,
                        '-p','ActiveState','-p','ControlGroup').splitlines())
            if fields['ActiveState'] not in ('failed','inactive'):
                cg=fields['ControlGroup'];q.need(Path(cg).name==unit,'Unidentified producer')
                pending[unit]=q.growth(cg,cap)
        win=int(q.out('powershell.exe','-NoProfile','-NonInteractive','-Command',
                    '[Math]::Min([long](Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1024,'
                    ' [long](Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory).AvailableBytes)'))
        linux=int(next(l.split()[1] for l in Path('/proc/meminfo').read_text().splitlines()
                       if l.startswith('MemAvailable:')))*1024
        required=(2<<30)+sum(pending.values())
        if min(linux,win)>required:
            print('Admission:',win,linux,required,pending,flush=True)
            raise SystemExit(subprocess.run(sys.argv[1:]).returncode)
        q.need(time.monotonic()<end,f'Admission denied: host {win}, guest {linux}, required {required}')
        time.sleep(6)


if __name__=='__main__':main()
