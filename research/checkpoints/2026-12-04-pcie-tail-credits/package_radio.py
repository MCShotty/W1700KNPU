"""Check the real r4/r5 radio archives in private read-only predecessor overlays."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import build_radio_fix as f
p=f.retire.pkg;name='kmod-mt7996e'
sha=f.sha;need=f.need
DEP={'kmod-mt76-connac':'00e09079a9e55ccd740a9807cc662bbee12c2de710064cb7e7f115e8023354fa',
     'kmod-hwmon-core':'a00bee12d80648982655c9321826ac1b4cc022ccf835fd0174cf1273b91e3756',
     'kmod-nf-flow':'6ff820764438ad127886e79eea7c44dbbf802453bfcb4c3b548e338df0e54e09',
     'kmod-airoha-eth':'816c00055b50f54144b631ed7b248f9a8c5e71568982609d37541ee4fb7ca1f1',
     'kmod-mac80211':'d2d6a900da804e7ff6ed9aa11265d86a1239782c8a46b7475df1651d3e32ee6b'}


def archive(d,ko,stamp,core=None):
    sys.path.insert(0,str(p.LINK))
    import apk_stage as apk
    from verify_merged_image import KMOD_OBJCOPY_ARGS
    (d/'src/mt7996').mkdir(parents=True);shutil.copyfile(ko,d/'src/mt7996/mt7996e.ko')
    modules={'kmod-mt76-core':core or (f.AREA.parent/'fwdl-retirement/core-a/mt76.ko','bf4234e280df22b7a7db0bd1e649dc4e19a0106aa76b431728051c464a963d89'),
             'kmod-mt76-connac':(p.M/'mt76-connac-lib.ko','d31505522029992b45f9c553f6ad35bc2e61ef1a4f8e180b11ffb32bbb7e9118')}
    for module,pin in modules.values():
        need(sha(module)==pin,'Different radio dependency');shutil.copyfile(module,d/'src'/module.name)
    dest=d/'stage/pkginfo';dest.mkdir(parents=True)
    deps=p.S/'ff3d-kmods-a/packages'
    need(sha(deps/'result.json')=='718a85dc543e249ca0694099b1a933cc8391250ba87a4ffc236602cd57a84801','Different dependency closure')
    for n,pin in DEP.items():
        source=deps/'stage/pkginfo'/(n+'.provides');need(sha(source)==pin,'Different dependency exports')
        shutil.copyfile(source,dest/source.name)
    cmd=apk.make_args(p.PREP,d,p.PKG,d/'src',stamp,['LINUX_DIR='+str(p.KBUILD),'BUILD_VARIANT='])
    for target,extra in [('list',[]),('archive',['NPU_PACKAGE='+name])]:
        result=subprocess.run(cmd+extra+['npu-package-'+target],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180)
        (d/(target+'.log')).write_bytes(result.stdout);need(result.returncode==0,'Package step failed: '+str(d/(target+'.log')))
        if target=='list':
            row,=[s.split('|') for s in result.stdout.decode().splitlines() if s.startswith('npu-package|'+name+'|')]
            pkg=Path(row[2]);need(pkg.is_relative_to(d/'out'),'Unexpected archive destination')
    meta=apk.apk_metadata(pkg)['info'];ex=d/'extracted';ex.mkdir()
    subprocess.run([p.HOST/'bin/apk','--no-network','--allow-untrusted','extract','--no-chown','--destination',ex,pkg],check=True)
    path,=ex.rglob('*.ko');expected=d/'expected.ko'
    subprocess.run([p.TC/'bin/aarch64-openwrt-linux-musl-objcopy',*KMOD_OBJCOPY_ARGS,ko,expected],check=True)
    need(path.relative_to(ex).as_posix()=='lib/modules/6.18.64/mt7996e.ko' and path.read_bytes()==expected.read_bytes()
         and meta['name']==name and meta['arch']=='aarch64_cortex-a53' and
         meta['depends']==json.loads((deps/'result.json').read_bytes())['packages'][name]['depends'],'Different payload/ABI')
    adjacent={}
    for pkgname,(module,pin) in modules.items():
        dependency,=pkg.parent.glob(pkgname+'-*.apk');dest=d/('extract-'+pkgname);dest.mkdir()
        x=apk.apk_metadata(dependency)['info']
        subprocess.run([p.HOST/'bin/apk','--no-network','--allow-untrusted','extract','--no-chown','--destination',dest,dependency],check=True)
        installed,=dest.rglob('*.ko');expected=d/('expected-'+module.name)
        subprocess.run([p.TC/'bin/aarch64-openwrt-linux-musl-objcopy',*KMOD_OBJCOPY_ARGS,module,expected],check=True)
        need(x['name']==pkgname and x['version']==meta['version'] and installed.read_bytes()==expected.read_bytes(),
             'Unexpected dependency payload')
        adjacent[pkgname]=dict(sha256=sha(dependency),installed=sha(installed),module=pin,depends=x['depends'])
    return dict(name=pkg.name,sha256=sha(pkg),installed=sha(path),module=sha(ko),version=meta['version'],depends=meta['depends'],adjacent=adjacent)


def inner(d):
    os.umask(0o022);os.environ.pop('STAGING_DIR',None)
    os.environ.update(PATH=f'{p.TC}/bin:{p.HOST}/bin:/usr/local/bin:/usr/bin:/bin',SOURCE_DATE_EPOCH='1793145600')
    stamp=f.AREA/'rro-fix-a/module.json';doc=json.loads(stamp.read_bytes())
    orig=p.M/'mt7996/mt7996e.ko';new=stamp.parent/'mt7996e.ko'
    need(sha(orig)==doc['parent']==f.PARENT and sha(new)==doc['module'] and sha(f.PATCH)==doc['patch'],'Changed radio')
    mk=p.PREP/p.PKGPATH;parent=mk.read_bytes()
    need(sha(mk)=='c0975de38e1f6586edc87fced528c75360a933fc933e9c86d708f7385d08c822' and
         parent.count(b'PKG_RELEASE:=2\n')==1,'Unexpected recipe')
    r4=parent.replace(b'PKG_RELEASE:=2\n',b'PKG_RELEASE:=4\n');mk.write_bytes(r4)
    need(sha(mk)=='ad51df7f16aeb17bda927021d10468d7c27c9fa59f5b847576de414779932f15','Wrong selected r4 recipe')
    a=archive(d/'r4',orig,stamp);r5=r4.replace(b'PKG_RELEASE:=4\n',b'PKG_RELEASE:=5\n');mk.write_bytes(r5)
    b=archive(d/'r5',new,stamp);again=archive(d/'r5-repeat',new,stamp)
    order=subprocess.check_output([p.HOST/'bin/apk','version','--test',a['version'],b['version']],text=True).strip()
    need(a['version'].endswith('-r4') and b['version'].endswith('-r5') and order=='<' and a['depends']==b['depends']
         and a['installed']!=b['installed'] and b==again,'Not a reproducible ABI-compatible upgrade')
    need(all(a['adjacent'][n]['installed']==v['installed'] and a['adjacent'][n]['depends']==v['depends']
             for n,v in b['adjacent'].items()),'Changed core or connac payload/dependencies')
    result=dict(parent=a,candidate=b,rebuild_equal=True,upgrade_order=order,recipe_sha256=sha(mk),
                recipe_git_blob=subprocess.check_output(['git','hash-object','--stdin'],input=r5).decode().strip(),
                full_fit=False,installed_on_device=False)
    (d/'package.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')


def launch(label):
    import re
    need(re.fullmatch('rro-apk-[a-z0-9]+',label),'Invalid package label');f.retire.space()
    need(shutil.disk_usage('/mnt/c').free>(40<<30)+(16<<20),'Insufficient host reserve')
    out=f.AREA/label;out.mkdir(mode=0o700)
    cmd=['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev',
         '--size',str(176<<20),'--tmpfs','/tmp','--overlay-src',p.PREP,'--tmp-overlay',p.PREP,
         '--overlay-src',p.KBUILD,'--tmp-overlay',p.KBUILD,'--ro-bind',p.ABI,p.KBUILD/'.vermagic','--bind',out,out,
         '--chdir',f.ROOT,'/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/bin:/bin',
         'PYTHONPATH='+':'.join(str(f.ROOT/q) for q in ('tools','tests','tests/npu','.local/npu-reset/python-lib')),
         '/usr/bin/python3','-B',__file__,label,'--inner']
    with (out/'build.log').open('xb') as fd:subprocess.run(cmd,check=True,stdout=fd,stderr=subprocess.STDOUT)
    return json.loads((out/'package.json').read_bytes())


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('label');ap.add_argument('--inner',action='store_true');args=ap.parse_args()
    if args.inner:inner(f.AREA/args.label)
    else:print(json.dumps(launch(args.label),sort_keys=True))
