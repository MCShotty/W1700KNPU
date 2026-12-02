"""Prepare a new writable world on the registered scratch filesystem, using only pinned local public Git sources."""
import argparse
import json
import os
from pathlib import Path
import subprocess

from source_cache import floors
from world_inputs import AREA, CONFIG, HOST, LOCK, ROOT, SAFE, digest, known, need, save, sources

PROJECT=Path('/project')
WORK_ROOT=PROJECT/'.build'
ALLOWED_SRC=('tools','firmware')
ETC=('alternatives','passwd','group','nsswitch.conf','ld.so.cache','ld.so.conf','ld.so.conf.d','localtime','manpath.config','perl','dpkg')
SOURCE_LOCK=ROOT/'firmware/source-lock.json'


def sysbox(box,run,*,overlay=None,lower=None):
    cmd=[box,'--unshare-all','--die-with-parent','--new-session','--cap-drop','ALL','--hostname','w1700k-builder','--ro-bind','/usr','/usr']
    for n in ('/bin','/sbin','/lib','/lib64'):
        p=Path(n)
        if p.is_symlink():cmd+=['--symlink',os.readlink(p),n]
        elif p.exists():cmd+=['--ro-bind',n,n]
    cmd+=['--dir','/etc']
    for n in ETC:
        f=Path('/etc')/n
        if f.exists():cmd+=['--ro-bind',f.resolve(strict=True),f]
    cmd+=['--dev','/dev','--proc','/proc','--tmpfs','/tmp','--dir','/run','--dir','/sys','--dir','/var',
          '--bind',run/'home','/home/build','--dir',PROJECT]
    for n in ALLOWED_SRC:cmd+=['--ro-bind',ROOT/n,PROJECT/n]
    if overlay is None:cmd+=['--bind',run/'build',WORK_ROOT]
    else:cmd+=['--overlay-src',lower if lower is not None else run/'build','--overlay',overlay[0],overlay[1],WORK_ROOT]
    cmd+=['--chdir',PROJECT]
    return cmd


def env():
    return dict(PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',HOME='/home/build',LC_ALL='C',TZ='UTC',
                PYTHONDONTWRITEBYTECODE='1',GIT_TERMINAL_PROMPT='0',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null')


def selected():
    lock=json.loads(known(SOURCE_LOCK,LOCK).read_bytes());relative=Path(lock['build_directory'])
    need(relative.parts==('.build','openwrt-ubi2-20261203-e5a5'),'Unexpected build directory')
    return lock,relative.name,PROJECT/relative


def runtime_probe(command,environment):
    # Check the actual namespace, not just the intended argv. No raw network or device operations.
    probe="""import json,os,sys; from pathlib import Path
iface=sorted(line.split(':')[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:])
print(json.dumps(dict(uid=os.getuid(),interfaces=iface,secret_home=Path('/home/captain').exists(),
windows=Path('/mnt/c').exists(),router_devices=any(Path('/dev').glob('mtd*')),source_ro=bool(os.statvfs('/project/firmware').f_flag&os.ST_RDONLY),
build_rw=not bool(os.statvfs('/project/.build').f_flag&os.ST_RDONLY))))"""
    data=json.loads(subprocess.check_output(command+['/usr/bin/python3','-B','-c',probe],env=environment,timeout=20))
    need(data==dict(uid=os.getuid(),interfaces=['lo'],secret_home=False,windows=False,router_devices=False,source_ro=True,build_rw=True)
         and data['uid']!=0,'Wrong isolation boundary')
    return data


def prepare(name):
    need(SAFE.fullmatch(name),'Unsafe run name')
    build,box=sources();budget=floors(2<<30);lock,dest_name,dest=selected()
    run=AREA/name;run.mkdir(mode=0o700)
    for n in ('home','build'): (run/n).mkdir(mode=0o700)
    refs={'openwrt':(build,lock['openwrt']['url'],lock['openwrt']['base'])}|{
          k:(build/'feeds'/k,r['url'],r['commit']) for k,r in lock['feeds'].items()}
    command=sysbox(box,run);local=env();local.update(GIT_CONFIG_COUNT=str(len(refs)),GIT_ALLOW_PROTOCOL='file')
    for i,(name,(source,url,pin)) in enumerate(refs.items()):
        gd=source/'.git';need(gd.is_dir() and gd.resolve(strict=True)==gd and url.startswith('https://github.com/') and
            subprocess.check_output(['git','-C',source,'rev-parse','HEAD'],text=True).strip()==pin,'Unexpected local Git input')
        command+=['--ro-bind',gd,'/sources/'+name]
        local['GIT_CONFIG_KEY_'+str(i)]='url.file:///sources/'+name+'.insteadOf'
        local['GIT_CONFIG_VALUE_'+str(i)]=url
    probe=runtime_probe(command,local)
    with (run/'prepare.log').open('xb') as log:
        r=subprocess.run(command+['/usr/bin/python3','-B',PROJECT/'tools/prepare_build.py'],env=local,stdin=subprocess.DEVNULL,
                         stdout=log,stderr=subprocess.STDOUT,timeout=1200,umask=0o022)
    need(r.returncode==0,'Clean preparation failed, see '+str(run/'prepare.log'))
    tree=run/'build'/dest_name
    known(tree/'.config',CONFIG)
    for n,(_,url,pin) in refs.items():
        repo=tree if n=='openwrt' else tree/'feeds'/n
        need(subprocess.check_output(['git','-C',repo,'rev-parse','HEAD'],text=True).strip()==pin and
             subprocess.check_output(['git','-C',repo,'remote','get-url','origin'],text=True).strip()==url,'New source mismatch')
    need(not any((tree/n).exists() for n in ('bin','build_dir','key-build','key-build.pub','dl')) and sources()[0]==build,
         'World inherited target outputs, downloads or signing files')
    save(run/'prepared.json',dict(format='w1700k-offline-world-preparation-v1',source_lock_sha256=LOCK,
         board_config_sha256=CONFIG,git_inputs={n:p for n,(_,_,p) in refs.items()},isolation=probe,
         native_prepare_sha256=digest(ROOT/'tools/prepare_build.py'),budget=budget,
         build_name=dest_name,public_source_only=True,old_target_outputs=False,world=False,hardware=False))
    print('Prepared offline world',digest(run/'prepared.json'),flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name');prepare(cli.parse_args().name)
