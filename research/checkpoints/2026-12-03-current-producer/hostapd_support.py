"""Package the script-only hostapd-common payload; never compile, run or imply a wpad daemon."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time

import producer_env as p
sys.path.insert(0,str(p.HOST/'research/checkpoints/2026-12-02-upstream-band-bypass'))
import wifi_userspace as user
apk=user.apk
PKG='hostapd-common'
REL='package/network/services/hostapd'
FILES={'dhcp-get-server.sh':('lib/netifd/dhcp-get-server.sh',0o755),'wpad.init':('etc/init.d/wpad',0o755),
       'wpad_acl.json':('usr/share/acl.d/wpad_acl.json',0o644),'wpad.json':('etc/capabilities/wpad.json',0o644)}
FIT='3ef0ae1ac0f583385613de255adede1c0b6acf20267de243abe846f658c3dc3c'
SQUASH='c2c0c7c3d292669489884f4a76abe908c4cb34659e3326b76daf3f18105b1152'


def headroom():
    p.replay.scratch_mount()
    here=Path(Path('/proc/self/cgroup').read_text().strip().split('::',1)[1])
    cap=int((Path('/sys/fs/cgroup')/here.relative_to('/')/'memory.max').read_text())
    p.require(cap in (48<<20,64<<20) and os.getpriority(os.PRIO_PROCESS,0)>=19,'Expected a small, bounded script packager')
    needed=p.link.RESERVE+p.cgroup_growth(here,cap)
    for unit,limit in [(f'w1700k-ff3d-full-{n}-a.service',1<<30) for n in ('v3','v31','wed')]+[
            ('w1700k-2cca-kernel-c.service',1408<<20)]:
        state=dict(s.split('=',1) for s in subprocess.check_output(['systemctl','--user','show',unit,'-p',
                   'ActiveState','-p','ControlGroup'],text=True).splitlines())
        if state['ActiveState'] in ('inactive','failed'):continue
        group=Path(state['ControlGroup'])
        p.require(group.name==unit and group!=here,'Unexpected worker cgroup')
        needed+=p.cgroup_growth(group,limit)
    avail=int(next(s.split()[1] for s in Path('/proc/meminfo').read_text().splitlines() if s.startswith('MemAvailable:')))*1024
    win=int(p.link.command(['powershell.exe','-NoProfile','-NonInteractive','-Command',
        '[Math]::Min([long](Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1024,'
        ' [long](Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory).AvailableBytes)']))
    p.require(p.storage.windows_query('W1700K-BuildScratch-20261021')['free_bytes']>=(12<<30)+(64<<20) and
              p.storage.observe(p.HOST)['host']['free_bytes']>=(12<<30)+(64<<20),'Host storage reserve')
    return dict(required=needed,guest=avail,windows=win,cap=cap,passed=min(avail,win)>=needed)


@contextmanager
def small_lock(work):
    fd=os.open(work/'small-packages.lock',os.O_RDWR|os.O_CREAT|os.O_CLOEXEC|os.O_NOFOLLOW,0o600)
    try:
        info=os.fstat(fd)
        p.require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==os.getuid() and
                  stat.S_IMODE(info.st_mode)==0o600,'Untrusted package lock')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield fd
    finally:os.close(fd)


def wait_for_budget():
    started=time.monotonic()
    while not (budget:=headroom())['passed']:
        print(json.dumps(budget),flush=True)
        p.require(time.monotonic()-started<240,'No space within the aggregate memory reserve')
        time.sleep(8)
    return budget


def run_package(name,worker):
    with small_lock(p.directory(p.SCRATCH,'dec03-2cca-audit')):
        return worker(name,wait_for_budget())


def source(build,audit):
    tree=audit['source']['exports']['openwrt']['trees'][1]
    pkg=p.directory(build,REL);recipe=p.path_under(pkg,'Makefile')
    want=lambda n:subprocess.check_output(['git','-C',build,'show',tree+':'+REL+'/'+n])
    p.require(recipe.read_bytes()==want('Makefile'),'Hostapd recipe differs from reviewed export')
    parsed=recipe.read_text().split('define Package/hostapd-common/install\n')
    p.require(len(parsed)==2,'Duplicate hostapd-common install recipe')
    install=parsed[1].split('\nendef',1)[0]
    p.require('$(PKG_BUILD_DIR)' not in install and all(install.count('./files/'+name)==1 for name in FILES)
              and install.count('$(INSTALL_BIN)')==install.count('$(INSTALL_DATA)')==2,'Not the reviewed script-only recipe')
    cfg=set((build/'.config').read_text().splitlines())
    p.require({'CONFIG_PACKAGE_hostapd-common=y','CONFIG_PACKAGE_wpad-openssl=y'}<=cfg,'Not selected')
    a=p.directory(p.SCRATCH,'dec03-2cca-audit');fit=p.path_under(a,'published.itb');rootfs=p.path_under(a,'fit/rootfs-1.bin')
    p.require(p.digest(fit)==FIT and p.digest(rootfs)==SQUASH,'Not the recorded released rootfs')
    files={}
    for src,(dest,mode) in FILES.items():
        blob=p.path_under(pkg/'files',src).read_bytes()
        shipped=subprocess.check_output(['unsquashfs','-processors','1','-mem','16M','-cat',rootfs,dest],timeout=30)
        p.require(blob==want('files/'+src)==shipped,'Support source differs from export or public release: '+src)
        if src.endswith('.json'):json.loads(blob)
        files[src]=dict(path=dest,mode=mode,sha256=hashlib.sha256(blob).hexdigest())
    return dict(source_lock_sha256=p.LOCK_PIN,tree=tree,recipe_sha256=p.digest(recipe),
                install_sha256=hashlib.sha256(install.encode()).hexdigest(),release_rootfs_sha256=SQUASH,files=files)


def make_args(build,d,receipt):
    obj=d/'support-obj';obj.mkdir()
    # An external receipt certifies the four data inputs, not a compiled hostapd/wpad executable.
    return apk.make_args(build,d,REL,obj,receipt,['NPU_PACKAGE='+PKG,'npu-package-archive'])


def run(name,budget):
    _,build,_,_,trees,_=p.sources();audit,_=p.read_pinned(p.AUDIT,p.AUDIT_PIN);inputs=source(build,audit)
    a=p.directory(p.SCRATCH,'dec03-2cca-audit');work=apk.new_work(a,name)
    p.save(work/'admission.json',budget);receipt=work/'verified-scripts.json';p.save(receipt,inputs)
    args=make_args(build,work,receipt)
    apk.run_make(build,work,args,'package')
    single,=(work/'out').rglob('*.apk');doc=user.metadata(single);dst=work/'extracted';apk.extract(build,work,single,dst)
    payload=user.archive_readback(doc,dst);want={r['path']:dict(sha256=r['sha256'],mode=r['mode']) for r in inputs['files'].values()}
    listing='lib/apk/packages/'+PKG+'.list'
    p.require(set(payload)==set(want)|{listing} and all(payload[n]==r for n,r in want.items()),'Unexpected package contents')
    entries=(dst/listing).read_text().splitlines()
    p.require(entries==sorted('/'+n for n in want),'Wrong installed-file list')
    info=doc['info'];hooks=doc['scripts'];post=hooks['post-install']
    p.require(info['name']==PKG and 'if [ -z "${IPKG_INSTROOT}" ]; then\n  killall -s HUP ubusd || true\nfi' in post
              and 'libc' in info['depends'],'Unexpected package identity or on-target hook')
    bad=apk.new_work(work,'missing-input');files=bad/'approved-files';files.mkdir()
    for item in FILES:
        if item!='wpad_acl.json':shutil.copyfile(p.path_under(build/REL/'files',item),files/item)
    neg=make_args(build,bad,receipt);tc=trees['toolchain'];host=tc.parent/'host'
    cmd=p.sandbox(bad)+['--overlay-src',str(build),'--tmp-overlay',str(build),'--ro-bind',str(files),str(build/REL/'files'),*neg]
    failed=subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=90,
                          env=dict(PATH=f'{tc}/bin:{host}/bin:/usr/bin:/bin',HOME='/tmp',LC_ALL='C'))
    (bad/'denial.log').write_bytes(failed.stdout)
    p.require(failed.returncode!=0 and b'wpad_acl.json' in failed.stdout and b'cannot stat' in failed.stdout and
              not list((bad/'out').rglob('*.apk')),'Missing support file was not rejected')
    p.require(inputs==source(build,audit),'Source drift during readback')
    result=dict(**inputs,identity=info['name'],version=info['version'],arch=info['arch'],depends=info['depends'],helper_files=p.support(),
                apk_sha256=p.digest(single),post_install_sha256=hashlib.sha256(post.encode()).hexdigest(),missing_input_rejected=True,
                scripts_executed=False,daemon_built=False,world=False,hardware=False)
    p.save(work/'result.json',result);print('Verified script-only hostapd-common:',p.digest(work/'result.json'),flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name');run_package(cli.parse_args().name,run)
