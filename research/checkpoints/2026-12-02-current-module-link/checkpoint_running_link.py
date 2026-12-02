"""Flush a verified snapshot of stable outputs of the live single-job Kbuild, without modifying its worktree."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import time

from refresh_inputs import ROOT, digest, link, path_under, read_pinned, require, save, storage
from recover_link import CURRENT, PIN

UNIT='w1700k-9fdf-kernel-recover-a.service'
RECOVERY='sync-9fdf-kernel-recovery-a'
RPIN='f714d4364132ced3de4df391e3383d5e3b5594928bd3cb2b0960761949a1b5d4'


def unit():
    keys=('LoadState','ActiveState','SubState','MainPID','InvocationID','ControlGroup')
    val=subprocess.check_output(['systemctl','--user','show',UNIT,*('--property='+k for k in keys)],text=True)
    state=dict(s.split('=',1) for s in val.splitlines())
    require((state['LoadState'],state['ActiveState'],state['SubState'])==('loaded','active','running'),'No live kernel worker')
    pid=int(state['MainPID'])
    require(pid>1 and b'recover_link.py\0' in Path(f'/proc/{pid}/cmdline').read_bytes() and
            Path(f'/proc/{pid}/cgroup').read_text().strip().endswith(state['ControlGroup']),'Wrong worker identity')
    return state


def stamp(st):
    return st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_size,st.st_mtime_ns,st.st_ctime_ns


def accepted(p,st,cut):
    if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_mtime_ns>=cut or st.st_size>(128<<20):
        return False
    n=p.name
    if n.endswith(('.tmp','.d','.o.tmp')) or n.startswith('.tmp'):return False
    if n.endswith(('.cmd','.o','.a')) and not st.st_size:return False
    if n.endswith('.o'):
        cmd=p.with_name('.'+n+'.cmd')
        try:x=cmd.lstat()
        except FileNotFoundError:return False
        if not stat.S_ISREG(x.st_mode) or not x.st_size or not st.st_mtime_ns<=x.st_mtime_ns<cut:return False
    return True


def run(name):
    before=unit()
    current=path_under(link.SCRATCH,CURRENT,directory=True)
    recovery=path_under(link.SCRATCH,RECOVERY,directory=True)
    rec,_=read_pinned(recovery/'recovery.json',RPIN)
    require(before['InvocationID']==rec['invocation'] and digest(current/'inputs.json')==PIN,'Mismatched worker receipt')
    d=shutil.disk_usage(link.SCRATCH)
    space=storage.evaluate(dict(host=storage.windows_query('W1700K-BuildScratch-20261021'),guest=dict(free_bytes=d.free,total_bytes=d.total)),
                           dict(snapshot=2<<30,cache=0,overlay=0,output=32<<20,margin=12<<30))
    require(space['passed'],'Not enough snapshot reserve')
    out=link.output_name(link.SCRATCH,name);out.mkdir()
    tree=path_under(current,'kbuild',directory=True);copy=out/'tree';copy.mkdir()
    cut=time.time_ns()-180*10**9
    stats,rows,total=Counter(),{},0
    for p in sorted(tree.rglob('*')):
        rel=p.relative_to(tree)
        try:st=p.lstat()
        except FileNotFoundError:continue
        if not accepted(p,st,cut):continue
        if p.resolve()!=p:continue
        target=copy/rel;target.parent.mkdir(exist_ok=True,parents=True)
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,'rb') as src:
            if stamp(os.fstat(src.fileno()))!=stamp(st):continue
            h=hashlib.sha256()
            with target.open('xb') as dst:
                while buf:=src.read(1<<20):
                    dst.write(buf);h.update(buf)
            stable=stamp(os.fstat(src.fileno()))==stamp(st)
        if not stable:
            target.unlink()
            continue
        os.chmod(target,stat.S_IMODE(st.st_mode))
        os.utime(target,ns=(st.st_atime_ns,st.st_mtime_ns))
        require(digest(target)==h.hexdigest(),'Snapshot copy differs')
        rows[rel.as_posix()]=dict(sha256=h.hexdigest(),bytes=st.st_size,mode=stat.S_IMODE(st.st_mode),mtime_ns=st.st_mtime_ns)
        total+=st.st_size
        stats['objects' if p.suffix=='.o' else 'other']+=1
        require(total<=2<<30,'Snapshot exceeded its declared limit')
    require(unit()==before and all(digest(copy/n)==row['sha256'] for n,row in rows.items()),'Snapshot integrity or worker changed')
    # A reused command is evidence only together with the exact completed output.
    for n in rows:
        rel=Path(n)
        if rel.suffix=='.o':
            require((rel.parent/('.'+rel.name+'.cmd')).as_posix() in rows,'Missing stable command record for '+n)
    save(out/'files.json',rows)
    save(out/'snapshot.json',dict(kernel_input_sha256=PIN,recovery_sha256=RPIN,invocation=rec['invocation'],
         boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),cutoff_unix_ns=cut,rows=len(rows),
         counts=dict(stats),bytes=total,roster_sha256=digest(out/'files.json'),selected_regular_files_only=True,
         kernel_complete=False,hardware=False))
    subprocess.run(['sync','-f',out],check=True)
    print('Durable stable-output snapshot:',digest(out/'snapshot.json'),dict(stats),total)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('name')
    run(p.parse_args().name)
