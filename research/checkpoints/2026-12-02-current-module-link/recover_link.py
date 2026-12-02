"""Resume the original one-job clean kernel after a WSL reboot using an independently verified subset."""
import argparse
from collections import Counter
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys

from elftools.common.exceptions import ELFError
from object_cache import equal_object
from refresh_inputs import EVIDENCE, HERE, LOCK, ROOT, configuration, digest, inventory, link, path_under, read_pinned, replay, require, save, storage, wifi
from kernel_build import capture

CURRENT='synced-9fdf-kernel-b'
PIN='228168b7758f0cb3183626cb5bb5a7e9165d60b9b528d784d9839e0d3d6d07a4'
OLD='refresh-kernel-a'
OLD_INPUT='b39f2caa14129ab85c3d4cd80eed7b9ff8978ff98bb0b7b6e483133fa1a102e6'
OLD_RESULT='bb9546e53c2f4c0e8a7c0d7707e82f26a7da5944c0eeef030204c0f6eeed572b'
OLD_PROJECT='b8225dd9616b4330b8e2f40fddc544b30fb5f0b1'
OLD_BOOT='36d3ce98ef994e45beb1e727c8eb42fa'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def replacements(old_src,new_src,old_build,new_build):
    pairs=[(str(old_src).encode(),str(new_src).encode()),(str(old_build).encode(),str(new_build).encode())]
    return lambda data:data.replace(*pairs[0]).replace(*pairs[1])


def command_file(path):
    return path.with_name('.'+path.name+'.cmd')


def seed(cache,old,src,old_src,rep,changed):
    rewrite=replacements(old_src,src,old,cache)
    dest=rep/'seed'
    dest.mkdir()
    files=sorted(cache.rglob('*'))
    latest=max(q.lstat().st_mtime_ns for q in files if q.is_file() and not q.is_symlink())
    cutoff=latest-180*10**9
    approved={}
    reasons=Counter()
    def record(k): reasons[k]+=1
    for p in files:
        rel=p.relative_to(cache)
        t=dest/rel
        prev=old/rel
        if p.is_symlink():
            if p==cache/'source' and p.resolve(strict=True)==src:
                t.symlink_to(src,target_is_directory=True)
                approved[str(rel)]={'target':str(src)}
            continue
        if p.is_dir(): continue
        if p.lstat().st_mtime_ns>=cutoff:
            record('recent'); continue
        n=p.name
        if n.startswith('.') and n.endswith('.o.cmd'): continue
        if (n.endswith(('.a','.ko','.mod','.mod.c','.d','.tmp')) or n in ('modules.order','Module.symvers','vmlinux','System.map')
                or n.endswith(('.a.cmd','.mod.cmd','.order.cmd'))):
            record('relink'); continue
        if not p.is_file() or not prev.is_file() or prev.is_symlink():
            record('no-reference'); continue
        if stat.S_IMODE(prev.stat().st_mode)!=stat.S_IMODE(p.stat().st_mode):
            record('mode-drift'); continue
        data=p.read_bytes()
        orig=prev.read_bytes()
        kind='identical'
        if n.endswith('.o'):
            cmd,oldcmd=command_file(p),command_file(prev)
            if not data or not cmd.is_file() or cmd.is_symlink() or not oldcmd.is_file() or cmd.stat().st_mtime_ns>=cutoff:
                record('missing-command'); continue
            cnt=cmd.read_bytes()
            if (not cnt.startswith(('savedcmd_'+rel.as_posix()+' :=').encode()) or cnt!=rewrite(oldcmd.read_bytes())
                    or any((str(src)+'/'+f).encode() in cnt for f in changed)):
                record('unverified-command'); continue
            try:
                match=equal_object(orig,data,rewrite)
            except (ELFError,ValueError,IndexError,KeyError,OverflowError,struct.error,TypeError):
                match=False
            if not match:
                record('recompile'); continue
            kind='target-object'
            t.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(cmd,command_file(t))
            approved[str(command_file(rel))]={'sha256':sha(cnt),'kind':'target-command'}
        elif data!=orig:
            if b'\0' in data or b'\0' in orig or rewrite(orig)!=data:
                record('regenerate'); continue
            kind='transformed-text'
        elif not data and n.endswith('.cmd'):
            record('empty-command'); continue
        t.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(p,t)
        approved[str(rel)]={'sha256':sha(data),'kind':kind}
        record(kind)
    require(bool(reasons['target-object']) and not (dest/'vmlinux').exists(),'No independently checkable compiler cache')
    require(digest(dest/'.config')==digest(cache/'.config') and (dest/'source').resolve(strict=True)==src,
            'Cache did not preserve selected kernel/config')
    for name,row in approved.items():
        f=dest/name
        require((f.is_symlink() and str(f.readlink())==row['target']) if 'target' in row else
                not f.is_symlink() and digest(f)==row['sha256'],'Failed to read back seed: '+name)
    save(rep/'seed-files.json',approved)
    return dict(eligible_counts=dict(reasons),files=len(approved),seed_roster_sha256=digest(rep/'seed-files.json'),
                excluded_recent_seconds=180,cutoff_unix_ns=cutoff)


def run(name):
    with ExitStack() as held:
        replay.acquire_writers(held)
        replay.scratch_mount()
        budget=link.admission(link.SCRATCH)
        free=shutil.disk_usage(link.SCRATCH)
        budget['recovery']=storage.evaluate(dict(host=storage.windows_query('W1700K-BuildScratch-20261021'),
                 guest=dict(free_bytes=free.free,total_bytes=free.total)),dict(snapshot=1<<30,cache=0,overlay=0,output=12<<30,margin=12<<30))
        require(budget['recovery']['passed'],'Recovery reserve insufficient')
        root=path_under(link.SCRATCH,CURRENT,directory=True)
        obj=path_under(root,'kbuild',directory=True)
        require(not (root/'kernel-result.json').exists() and not (obj/'vmlinux').exists(),'Expected interrupted pre-link')
        boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip().replace('-','')
        require(boot!=OLD_BOOT and subprocess.check_output(['systemctl','--user','show','w1700k-9fdf-kernel-b.service',
                '-p','LoadState','--value'],text=True).strip()=='not-found','Original kernel job is not known to be gone')
        ev,lk,_,seedpath,trees,exp=configuration()
        data,_=read_pinned(root/'inputs.json',PIN)
        old,par,_=wifi.parent(OLD,OLD_RESULT,OLD_INPUT,OLD_PROJECT)
        args=[str(ROOT/link.BWRAP),'--unshare-all','--die-with-parent','--ro-bind','/','/','--bind',str(obj),str(obj),
              '--tmpfs','/tmp','--proc','/proc','--dev','/dev','/usr/bin/make','-C',str(trees['kernel']),'O='+str(obj),'-j1']
        tools={f:digest(HERE/f) for f in ('refresh_inputs.py','build_kernel.py')}
        recovery={f:digest(HERE/f) for f in ('recover_link.py','object_cache.py')}
        require(data['source_lock_sha256']==digest(LOCK) and data['sync_evidence_sha256']==EVIDENCE and
                data['scripts']==tools and data['argv']==args and data['clean_output'] is True and
                data['config_seed_sha256']==digest(seedpath) and data['config_sha256']==digest(obj/'.config')==par['config_sha256']
                and data['source_trees']==exp and data['paths']=={k:str(p) for k,p in trees.items()} and data['env']==par['env'],
                'Wrong original build inputs')
        rep=link.output_name(link.SCRATCH,name)
        rep.mkdir()
        save(rep/'admission.json',budget)
        for tag,p in trees.items():
            require(digest(root/(tag+'-inputs.jsonl'))==exp[tag]['sha256'] and inventory(p)==exp[tag],
                    'Pre-recovery source drift: '+tag)
        before=capture(obj,rep/'interrupted-kbuild.jsonl')
        used=seed(obj,old,trees['kernel'],Path(par['paths']['kernel']),rep,[r['path'] for r in ev['prepared']['kernel_files']])
        save(rep/'recovery.json',dict(kernel_inputs_sha256=PIN,old_complete_kernel_sha256=OLD_RESULT,tools=recovery,
             original_invocation=data['invocation'],invocation=os.environ.get('INVOCATION_ID'),current_boot_id=boot,
             interrupted=before,**used))
        print('Verified seed:',used,flush=True)
        displaced=rep/'interrupted-kbuild'
        require(obj.resolve()==root/'kbuild' and not displaced.exists() and (rep/'seed').stat().st_dev==obj.stat().st_dev,
                'Cannot preserve original partial output')
        os.rename(obj,displaced)
        try: os.rename(rep/'seed',obj)
        except BaseException:
            os.rename(displaced,obj)
            raise
        subprocess.run(['sync','-f',obj],check=True)
        with (rep/'build.log').open('xb') as out:
            for goals in (['olddefconfig'],['vmlinux','modules']):
                subprocess.run(args+goals,env=data['env'],stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,
                               check=True,timeout=10800,umask=0o022)
                require(digest(obj/'.config')==data['config_sha256'],'Kernel Kconfig drift')
        require(all(inventory(v)==exp[k] for k,v in trees.items()) and digest(root/'inputs.json')==PIN and
                digest(LOCK)==data['source_lock_sha256'] and all(digest(HERE/f)==v for f,v in (tools|recovery).items()),
                'Final inputs differ')
        paths=['vmlinux','Module.symvers','modules.order',*(str(wifi.DRIVER/n) for n in ('airoha_npu.ko','airoha-eth.ko'))]
        hashes={n:digest(path_under(obj,n)) for n in paths}
        table=wifi.symvers([obj/'Module.symvers'])
        require((obj/'include/config/kernel.release').read_text().strip()==lk['kernel'] and
                all(table.get(edge)=='airoha_npu' for edge in link.NEW_EDGES),'Bad release or exports')
        for n in paths[-2:]:
            mod=wifi.module(obj/n)
            require(mod['vermagic'].split()[0]==lk['kernel'] and not set(mod['imports'])-table.keys(),'Unresolved in-tree module')
        save(root/'kernel-result.json',dict(inputs_sha256=PIN,outputs=hashes,export_names=len(table),source_rechecked=True,
                    recovery_name=name,recovery_sha256=digest(rep/'recovery.json'),world=False,hardware=False))
        subprocess.run(['sync','-f',root],check=True)
        print('Recovered current kernel result:',digest(root/'kernel-result.json'),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('name')
    run(p.parse_args().name)
