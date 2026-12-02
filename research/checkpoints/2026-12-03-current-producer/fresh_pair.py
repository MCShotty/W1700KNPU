"""Clean-build all checked pair components with current source at reproducible logical paths in private mounts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

import producer_env as p
from hostapd_support import small_lock

OLD_PARENT='openwrt-upgrade-20261202'
PACKAGE='checked-pair'
PUBLIC='official/extracted/lib/firmware/airoha'
MANIFEST='9477d41f2d6af41e2968886a17dd7adb9cb035e66c21bbfb3ceb8373cdd43ad6'
EXPECTED=('e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643',
          '61a75afb052feed2ceb2f3023e16f50317c05c78f9c8e564bf01924ce39c7ec1')
NAMES=['en7581_MT7996_npu_rv32.bin','en7581_MT7996_npu_data.bin']
sha=lambda b:hashlib.sha256(b).hexdigest()


def budget(worker='rv32-build'):
    p.replay.scratch_mount();cap=384<<20
    here=Path(Path('/proc/self/cgroup').read_text().strip().split('::',1)[1])
    p.require(os.getpriority(os.PRIO_PROCESS,0)>=19,'Expected a low-priority compile')
    growth={worker:p.cgroup_growth(here,cap)}
    units={f'w1700k-ff3d-full-{n}-a.service':1<<30 for n in ('v3','v31','wed')}
    units['w1700k-2cca-kernel-c.service']=1408<<20
    for unit,limit in units.items():
        state=dict(x.split('=',1) for x in subprocess.check_output(['systemctl','--user','show',unit,'-p','ActiveState','-p','ControlGroup'],text=True).splitlines())
        if state['ActiveState'] in ('inactive','failed'):continue
        g=Path(state['ControlGroup']);p.require(g.name==unit,'Unexpected simultaneous worker')
        growth[unit]=p.cgroup_growth(g,limit)
    required=p.link.RESERVE+sum(growth.values())
    win=int(p.link.command(['powershell.exe','-NoProfile','-NonInteractive','-Command',
          '[Math]::Min([long](Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1024,'
          ' [long](Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory).AvailableBytes)']))
    avail=int(next(x.split()[1] for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:')))*1024
    p.require(min(win,avail)>=required and p.storage.windows_query('W1700K-BuildScratch-20261021')['free_bytes']>13<<30 and
              shutil.disk_usage(p.SCRATCH).free>13<<30 and p.storage.observe(p.HOST)['host']['free_bytes']>=(12<<30)+(64<<20),
              'Insufficient simultaneous RV32 build reserve')
    return dict(cap=cap,worker_growth=growth,required=required,windows=win,guest=avail,swap=0)


def run(name):
    area=p.directory(p.SCRATCH,'dec03-2cca-audit')
    with small_lock(area):
        adm=budget()
        p.sources()
        oldparent=p.directory(p.SCRATCH,OLD_PARENT);old=p.directory(oldparent,PACKAGE)
        reference,_=p.read_pinned(old/'manifest.json',MANIFEST)
        native=p.path_under(p.HOST,p.link.BWRAP)
        retained={n:p.digest(p.path_under(old,n)) for n in ('CODE.bin','DATA.bin','manifest.json')}
        outside=p.digest(p.path_under(p.HOST,'firmware/source-lock.json'))
        work=p.link.output_name(area,name);work.mkdir();shadow=work/'logical';shadow.mkdir()
        (shadow/PUBLIC).mkdir(parents=True);originals=work/'public';originals.mkdir()
        source=p.directory(p.SCRATCH,'rebase-ff3d-20261202/official-snapshot/selected-components/root/lib/firmware/airoha')
        for n,pin in zip(NAMES,EXPECTED,strict=True):
            raw=p.path_under(source,n).read_bytes();p.require(sha(raw)==pin,'Wrong official original')
            with (originals/n).open('xb') as f:f.write(raw)
        box=[str(native),'--unshare-all','--die-with-parent','--ro-bind','/','/','--tmpfs','/tmp','--proc','/proc','--dev','/dev']
        for sub in ('firmware','tests','tools'):box+=['--ro-bind',str(p.ROOT/sub),str(p.HOST/sub)]
        box+=['--bind',str(shadow),str(oldparent),'--ro-bind',str(originals),str(oldparent/PUBLIC),'--chdir',str(p.HOST)]
        env=dict(PATH='/usr/local/bin:/usr/bin:/bin',HOME='/tmp',LC_ALL='C',PYTHONDONTWRITEBYTECODE='1',
                 PYTHONPATH=os.pathsep.join(str(p.HOST/x) for x in ('tools','tests/npu','tests','.local/npu-reset/python-lib')))
        verify='import os,hashlib,sys; from pathlib import Path; print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest(),os.path.lexists(sys.argv[2]))'
        proof=subprocess.check_output(box+['/usr/bin/python3','-B','-c',verify,str(p.HOST/'firmware/source-lock.json'),str(old)],
                                      env=env,text=True,timeout=20).strip()
        p.require(proof==p.LOCK_PIN+' False' and not (shadow/PACKAGE).exists(),'Wrong private source or occupied logical output')
        compilers=[Path('/usr/bin/clang').resolve(strict=True),
                   (p.HOST/'.local/npu-barrier/lld/usr/lib/llvm-21/bin/ld.lld').resolve(strict=True)]
        argv=box+['/usr/bin/python3','-B',str(p.HOST/'tools/build_npu_pair.py'),'--output',str(old),
                  '--firmware-directory',str(oldparent/PUBLIC)]
        p.save(work/'inputs.json',dict(source_lock_sha256=p.LOCK_PIN,private_probe=proof,external_lock_sha256=outside,
               reference_manifest_sha256=MANIFEST,source_builder_sha256=p.digest(p.ROOT/'tools/build_npu_pair.py'),
               helpers_sha256={x.name:p.digest(x) for x in (Path(__file__).resolve(),Path(p.__file__).resolve())},
               compilers={str(x):p.digest(x) for x in compilers},original_sha256=EXPECTED,sandbox_sha256=p.digest(native),
               argv=argv,clean_output=True,admission=adm,invocation=os.environ['INVOCATION_ID']))
        with (work/'compile.log').open('xb') as log:
            subprocess.run(argv,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=600,umask=0o022)
        out=p.directory(shadow,PACKAGE);manifest=json.loads(p.path_under(out,'manifest.json').read_bytes())
        new={n:p.digest(p.path_under(out,n)) for n in retained}
        p.require(p.digest(p.HOST/'firmware/source-lock.json')==outside and p.digest(p.ROOT/'firmware/source-lock.json')==p.LOCK_PIN and
                  {n:p.digest(p.path_under(old,n)) for n in retained}==retained,'Host worktrees or original generated files changed')
        p.require(new['CODE.bin']==retained['CODE.bin'] and new['DATA.bin']==retained['DATA.bin'] and
                  set(manifest)==set(reference) and all(manifest[k]==reference[k] for k in manifest.keys()-{'components','host_inputs'}),
                  'Clean build changed the checked image or a normative manifest field')
        note={}
        for k,rel in manifest['symbol_files'].items():
            relative=(p.HOST/rel).relative_to(old)
            actual=p.path_under(out,relative);ref=p.path_under(old,relative)
            p.require(actual.stat().st_ino!=ref.stat().st_ino and manifest['components'][k]['path']==str(old/relative) and
                      manifest['components'][k]['sha256']==p.digest(actual) and reference['components'][k]['sha256']==p.digest(ref),
                      'Component identity not bound to the private new output')
            note[k]=p.digest(actual)==p.digest(ref)
        host={}
        for rel in manifest['host_files']:
            relative=(p.HOST/rel).relative_to(old);newfile=p.path_under(out,relative);oldfile=p.path_under(old,relative)
            p.require(newfile.stat().st_ino!=oldfile.stat().st_ino and p.digest(newfile)==manifest['host_inputs'][rel] and
                      p.digest(oldfile)==reference['host_inputs'][rel],'Host fixture drift')
            host[relative.name]=p.digest(newfile)==p.digest(oldfile)
        result=dict(format='w1700k-fresh-rv32-pair-v1',inputs_sha256=p.digest(work/'inputs.json'),source_lock_sha256=p.LOCK_PIN,
               original_inputs=EXPECTED,output_files=new,clean_component_elfs=len(note),matching_component_elfs=note,
               matching_host_files=host,identical_manifest=new['manifest.json']==MANIFEST,hooks=len(manifest['hooks']),
               sections=len(manifest['sections']),full_code_and_data_identical=True,old_checkout_changed=False,
               loader_provisioned=False,world=False,hardware=False)
        p.save(work/'result.json',result);print('Clean RV32 pair:',p.digest(work/'result.json'),json.dumps(new),flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name');run(cli.parse_args().name)
