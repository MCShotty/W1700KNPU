"""Repair only proven excess group-write bits on the December generated source inputs."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

from build_radio import SCOPES
from refresh_inputs import (LOCK, PARENT_INPUT, PARENT_RUN, PREPARED, ROOT, current_evidence, digest,
                           link, path_under, read_pinned, replay, require, save, source_rules)

OVERLAYS = ('target/linux/generic/files', 'target/linux/airoha/files-6.18')
FAILED = '6a0e3261d757516687039c1daa6fc483f3c4e19414963dc25534c11885c9aa6a'


def candidate(path, root, target, pin=None, kind='sha256', owner=None):
    st = path.lstat()
    directory = stat.S_ISDIR(st.st_mode)
    require(directory == (pin is None), 'Wrong input type: '+str(path))
    path_under(root, path, directory=directory)
    expect = stat.S_IFDIR if directory else stat.S_IFREG
    require(stat.S_IFMT(st.st_mode) == expect and (directory or st.st_nlink == 1), 'Nonregular or shared entry: '+str(path))
    if owner is not None:
        require((st.st_uid, st.st_gid) == owner, 'Source owner changed')
    mode = stat.S_IMODE(st.st_mode)
    require(mode in (target, target | 0o020), 'Unexpected source permissions: '+str(path))
    if mode == target:
        return
    if not directory:
        data = path.read_bytes()
        seen = (hashlib.sha256(data) if kind == 'sha256' else
                hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data)).hexdigest()
        require(seen == pin, 'Do not change permissions on a modified input: '+str(path))
    return path, st, target


def checkout_plan(build, lock, evidence):
    tree, = (r['tracked_patched_tree'] for r in evidence['source_export'] if r['component'] == 'openwrt')
    scopes = (*OVERLAYS, *SCOPES)
    raw = subprocess.check_output(['git','-C',build,'ls-tree','-rz',tree,'--',*scopes])
    files = {}
    for entry in raw.rstrip(b'\0').split(b'\0'):
        meta, name = entry.split(b'\t', 1)
        mode, obj, oid = meta.split()
        require(obj == b'blob' and mode in (b'100644',b'100755'), 'Unknown source type')
        files[name.decode()] = int(mode,8)&0o777,oid.decode(),'git'
    for r in lock['openwrt']['changed_files']:
        n = r['path']
        if any(n == s or n.startswith(s+'/') for s in scopes):
            files[n] = int(r['mode'],8),r['sha256'],'sha256'
    directories = {p for n in files for p in (build/n).parents
                   if any(p.is_relative_to(build/s) for s in scopes)}
    return [row for row in [*(candidate(build/n,build,*spec) for n,spec in sorted(files.items())),
                            *(candidate(p,build,0o755) for p in sorted(directories))] if row]


def kernel_plan(build, evidence):
    parent, _ = read_pinned(link.SCRATCH / PARENT_RUN / 'inputs.json', PARENT_INPUT)
    rules = source_rules(evidence['prepared'])['kernel']
    old = path_under(link.SCRATCH, PARENT_RUN+'/kernel-inputs.jsonl')
    actual = path_under(link.SCRATCH,'synced-9fdf-kernel-a/kernel-inputs.jsonl')
    require(digest(old) == parent['source_trees']['kernel']['sha256'] and digest(actual) == FAILED, 'Unverified tables')
    kernel = path_under(link.SCRATCH, PREPARED+'/linux-6.18.64',directory=True)
    affected = []
    with old.open() as left, actual.open() as right:
        for l,r in zip(left,right,strict=True):
            p,m = json.loads(l)
            q,n = json.loads(r)
            if p in rules:
                p,before,after = rules[p]
                require(m['sha256'] == before, 'Wrong predecessor')
                m['sha256'] = after
            require(q == p and dict(n,mode=m['mode']) == m,'Unreviewed kernel difference: '+p)
            if n != m:
                require(n['mode'] == m['mode']|0o020 and not m['mode']&0o020 and
                        any((build/s/p).exists() for s in OVERLAYS),'Unexpected non-overlay mode change')
                row = candidate(kernel/p,kernel,m['mode'],m.get('sha256'),owner=(m['uid'],m['gid']))
                if row:
                    affected.append(row)
    return affected


def run(apply, receipt):
    with ExitStack() as held:
        replay.acquire_writers(held)
        replay.scratch_mount()
        e = current_evidence()
        lock, _ = read_pinned(LOCK,e['source_lock_sha256'])
        build = path_under(ROOT,lock['build_directory'],directory=True)
        check, kernel = checkout_plan(build,lock,e),kernel_plan(build,e)
        plan = check+kernel
        require(len({p for p,_,_ in plan}) == len(plan),'Duplicate correction')
        print('Checked corrections: checkout',len(check),'prepared kernel',len(kernel),flush=True)
        if not apply:
            return
        base = path_under(ROOT/'.local','upstream-refresh-20261202-e',directory=True)
        require(receipt == base/'mode-correction.json' and not os.path.lexists(receipt), 'Use the new local correction receipt')
        for p,st,target in plan:
            fd = os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
            try:
                s = os.fstat(fd)
                require((s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_ctime_ns) ==
                        (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_ctime_ns), 'Input changed since inspection')
                os.fchmod(fd,target)
                require(stat.S_IMODE(os.fstat(fd).st_mode)==target,'Mode readback failed')
            finally:
                os.close(fd)
        save(receipt,dict(lock=e['source_lock_sha256'],failed_inventory=FAILED,checkout=len(check),kernel=len(kernel),
                          changes=[(str(p.relative_to(ROOT)),oct(stat.S_IMODE(s.st_mode)),oct(m)) for p,s,m in plan]))


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--apply',type=Path,metavar='NEW_RECEIPT')
    a=p.parse_args()
    run(a.apply is not None,a.apply.resolve() if a.apply else None)
