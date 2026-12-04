"""Stage the actual r5/r6 kmod archives or reconstruct the full tx6p4 source export."""
import argparse
from hashlib import sha256
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import build_hold as build
from build_hold import AREA, HERE, ROOT, need, sha
import package_radio as apk
p=apk.p;RELEASE=build.old.PATCH.with_name(build.PATCH)
PARENT_COMMIT='db82588c9ea9a3efa61a84ea0a0221aab3ab2645'
PARENT_LOCK='761a11a9ce8e4ed27de132169847d44bd588004c2b63c740d786ec7dae9fddba'


def get(p):return json.loads(p.read_bytes())


def packages(out):
    stamp=AREA/'radio-hold-b/module.json';m=get(stamp);prev=get(build.PRE/'TX6P3.json')['packages']
    older=AREA/'rro-fix-a/mt7996e.ko';new=stamp.parent/'mt7996e.ko'
    need(sha(older)==m['parent']==build.PARENT and sha(new)==m['module'] and sha(RELEASE)==m['patch'],'Wrong radio module')
    mk=p.PREP/p.PKGPATH;orig=mk.read_bytes()
    need(sha(mk)=='c0975de38e1f6586edc87fced528c75360a933fc933e9c86d708f7385d08c822' and
         orig.count(b'PKG_RELEASE:=2\n')==1,'Unexpected package recipe')
    r5=orig.replace(b'PKG_RELEASE:=2\n',b'PKG_RELEASE:=5\n');mk.write_bytes(r5)
    need(sha(mk)==prev['recipe_sha256'],'Wrong parent recipe')
    with tempfile.TemporaryDirectory(dir='/tmp') as t:
        tmp=Path(t);a=apk.archive(tmp/'r5',older,stamp)
        need(a==prev['candidate'],'Published r5 archive did not reproduce')
        r6=r5.replace(b'PKG_RELEASE:=5\n',b'PKG_RELEASE:=6\n');mk.write_bytes(r6)
        b=apk.archive(tmp/'r6',new,stamp);again=apk.archive(tmp/'repeat',new,stamp)
        candidate,=[f for f in (tmp/'r6/out').rglob('*.apk') if f.name==b['name']]
        shutil.copyfile(candidate,out/candidate.name)
    order=subprocess.check_output([p.HOST/'bin/apk','version','--test',a['version'],b['version']],text=True).strip()
    need(b==again and a['depends']==b['depends'] and a['installed']!=b['installed'] and
         a['version'].endswith('-r5') and b['version'].endswith('-r6') and order=='<' and
         all(all(v[k]==a['adjacent'][n][k] for k in ('depends','module','installed')) for n,v in b['adjacent'].items()),
         'Not a reproducible ABI-compatible upgrade')
    return dict(parent=a,candidate=b,rebuild_equal=True,upgrade_order=order,recipe_sha256=sha(mk),
        recipe_git_blob=subprocess.check_output(['git','hash-object','--stdin'],input=r6).decode().strip(),
        full_fit=False,installed_on_device=False)


def export(out):
    raw=p.git(ROOT,'show',PARENT_COMMIT+':firmware/source-lock.json');src=ROOT/'firmware/source-lock.json'
    need(sha256(raw).hexdigest()==PARENT_LOCK,'Unexpected parent')
    a,b=json.loads(raw),get(src);files=lambda c:{r['path']:r for r in c['openwrt']['changed_files']}
    old,new=files(a),files(b);changed={k for k in old.keys()|new.keys() if old.get(k)!=new.get(k)}
    target=p.PKG+'/patches/'+RELEASE.name;mod=get(AREA/'radio-hold-b/module.json');apkdoc=get(AREA/'hold-apk-b/package.json')
    need(changed=={target,p.PKGPATH,'version'} and all(a[k]==b[k] for k in a if k not in ('snapshot','openwrt','build_directory'))
        and all(a['openwrt'][k]==b['openwrt'][k] for k in a['openwrt'] if k!='changed_files') and
        new[target]['sha256']==sha(RELEASE)==mod['patch'] and new[p.PKGPATH]['sha256']==apkdoc['recipe_sha256'] and
        apkdoc['candidate']['module']==mod['module'],'Unexpected source selection')
    for path in (build.old.retire.PATCH,build.old.PATCH,RELEASE):shutil.copyfile(path,p.PREP/p.PKG/'patches'/path.name)
    result=p.materialize(b)
    need(sha(p.PREP/p.PKGPATH)==apkdoc['recipe_sha256'] and (p.PREP/'version').read_text().strip().endswith('-tx6p4'),
         'Wrong export')
    return dict(source_lock=sha(src),parent_lock=PARENT_LOCK,changed_export_files=sorted(changed),module=mod,
                packages=apkdoc,export=result,firmware_pair_unchanged=True,full_fit=False,physical=False)


def launch(label,action,runner=__file__,prefix='hold'):
    need(re.fullmatch(re.escape(prefix)+'-'+('apk' if action=='package' else 'export')+'-[a-z]+',label),'Invalid output')
    build.old.retire.space();need(shutil.disk_usage('/mnt/c').free>(40<<30)+(24<<20),'Insufficient disk reserve')
    out=AREA/label;out.mkdir(mode=0o700)
    args=['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev',
        '--size',str(192<<20),'--tmpfs','/tmp','--overlay-src',p.PREP,'--tmp-overlay',p.PREP,
        '--overlay-src',p.KBUILD,'--tmp-overlay',p.KBUILD,'--ro-bind',p.ABI,p.KBUILD/'.vermagic','--bind',out,out,
        '--chdir',ROOT,'/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/bin:/bin',
        'PYTHONPATH='+':'.join(str(ROOT/k) for k in ('tools','tests','tests/npu','.local/npu-reset/python-lib')),
        '/usr/bin/python3','-B',runner,action,label,'--inner']
    with (out/'check.log').open('xb') as f:subprocess.run(args,stdout=f,stderr=subprocess.STDOUT,check=True)
    return get(out/(action+'.json'))


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=('package','export'));ap.add_argument('label')
    ap.add_argument('--inner',action='store_true');ap.add_argument('--write',action='store_true');a=ap.parse_args()
    if a.inner:
        os.umask(0o022);os.environ.pop('STAGING_DIR',None)
        os.environ.update(PATH=f'{p.TC}/bin:{p.HOST}/bin:/usr/local/bin:/usr/bin:/bin',SOURCE_DATE_EPOCH='1793145600')
        out=AREA/a.label;doc=(packages if a.action=='package' else export)(out)
        (out/(a.action+'.json')).write_text(json.dumps(doc,sort_keys=True,indent=2)+'\n')
    else:
        doc=launch(a.label,a.action)
        if a.write:
            need(a.action=='export','Only select an entire export');(HERE/'TX6P4.json').write_text(json.dumps(doc,sort_keys=True,indent=2)+'\n')
        else:print(json.dumps(doc,sort_keys=True))
