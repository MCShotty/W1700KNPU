"""Package the corrected core and verify its complete source export without installing a firmware image."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import build_core as core
from build_core import AREA,HERE,ROOT,need,sha

PRE=HERE.parent/'2026-12-04-tx6p3-activation';sys.path.insert(0,str(PRE))
import select_hold as hold
p=hold.p;apk=hold.apk


def get(p):return json.loads(p.read_bytes())


def package(out):
    old=get(PRE/'TX6P4.json');stamp=AREA/'publish-core-a/core.json';built=get(stamp)
    radio=AREA/'radio-hold-b/mt7996e.ko';new=stamp.parent/'mt76.ko'
    need(sha(radio)==old['module']['module'] and sha(new)==built['module'] and built['parent']==core.PARENT and
         sha(core.PATCH)==built['patch'],'Wrong staged inputs')
    mk=p.PREP/p.PKGPATH;raw=mk.read_bytes()
    need(sha(mk)=='c0975de38e1f6586edc87fced528c75360a933fc933e9c86d708f7385d08c822' and raw.count(b'PKG_RELEASE:=2\n')==1,'Wrong recipe')
    r6=raw.replace(b'PKG_RELEASE:=2\n',b'PKG_RELEASE:=6\n');mk.write_bytes(r6)
    need(sha(mk)==old['packages']['recipe_sha256'],'Wrong parent recipe')
    with tempfile.TemporaryDirectory(dir='/tmp') as t:
        tmp=Path(t);a=apk.archive(tmp/'r6',radio,stamp)
        need(a==old['packages']['candidate'],'r6 archive drift')
        r7=r6.replace(b'PKG_RELEASE:=6\n',b'PKG_RELEASE:=7\n');mk.write_bytes(r7)
        pair=(new,built['module']);b=apk.archive(tmp/'r7',radio,stamp,pair);repeat=apk.archive(tmp/'again',radio,stamp,pair)
        file,=(tmp/'r7/out').rglob('kmod-mt76-core-*.apk');shutil.copyfile(file,out/file.name)
    order=subprocess.check_output([p.HOST/'bin/apk','version','--test',a['version'],b['version']],text=True).strip()
    x=a['adjacent']['kmod-mt76-core'];y=b['adjacent']['kmod-mt76-core']
    need(order=='<' and b==repeat and b['version'].endswith('-r7') and a['installed']==b['installed'] and a['depends']==b['depends']
         and x['installed']!=y['installed'] and x['depends']==y['depends'] and
         all(a['adjacent']['kmod-mt76-connac'][k]==b['adjacent']['kmod-mt76-connac'][k] for k in ('module','installed','depends')),
         'Not a reproducible core-only payload change')
    return dict(parent=a,candidate=b,rebuild_equal=True,upgrade_order=order,core_apk=file.name,recipe_sha256=sha(mk),
                recipe_git_blob=subprocess.check_output(['git','hash-object','--stdin'],input=r7).decode().strip(),physical=False)


def export(out):
    prev='129027ceabeaf8d48b3a0c5cdb9ecb7c7beba64e'
    raw=p.git(ROOT,'show',prev+':firmware/source-lock.json');src=ROOT/'firmware/source-lock.json';a,b=json.loads(raw),get(src)
    need(sha256(raw).hexdigest()==get(PRE/'TX6P4.json')['source_lock'],'Wrong preceding lock')
    files=lambda doc:{v['path']:v for v in doc['openwrt']['changed_files']}
    old,new=files(a),files(b);delta={k for k in old.keys()|new.keys() if old.get(k)!=new.get(k)}
    mod=get(AREA/'publish-core-a/core.json');pkg=get(AREA/'publish-apk-a/package.json');key=p.PKG+'/patches/'+core.PATCH.name
    need(delta=={key,p.PKGPATH,'version'} and all(a[k]==b[k] for k in a if k not in ('openwrt','snapshot','build_directory'))
         and all(a['openwrt'][k]==b['openwrt'][k] for k in a['openwrt'] if k!='changed_files') and
         new[key]['sha256']==mod['patch']==sha(core.PATCH) and new[p.PKGPATH]['sha256']==pkg['recipe_sha256'] and
         pkg['candidate']['adjacent']['kmod-mt76-core']['module']==mod['module'],'Wrong export')
    for path in (core.radio.retire.PATCH,core.radio.PATCH,hold.RELEASE,core.PATCH):shutil.copyfile(path,p.PREP/p.PKG/'patches'/path.name)
    result=p.materialize(b)
    need(sha(p.PREP/p.PKGPATH)==pkg['recipe_sha256'] and (p.PREP/'version').read_text().strip().endswith('-tx6p5'),'Wrong selected package release')
    return dict(source_lock=sha(src),parent_lock=sha256(raw).hexdigest(),module=mod,packages=pkg,export=result,
                changed_export_files=sorted(delta),firmware_pair_unchanged=True,full_fit=False,physical=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=('package','export'));ap.add_argument('label')
    ap.add_argument('--inner',action='store_true');ap.add_argument('--write',action='store_true');a=ap.parse_args()
    if a.inner:
        os.umask(0o022);os.environ.pop('STAGING_DIR',None)
        os.environ.update(PATH=f'{p.TC}/bin:{p.HOST}/bin:/usr/local/bin:/usr/bin:/bin',SOURCE_DATE_EPOCH='1793145600')
        out=AREA/a.label;doc=(package if a.action=='package' else export)(out)
        (out/(a.action+'.json')).write_text(json.dumps(doc,sort_keys=True,indent=2)+'\n')
    else:
        doc=hold.launch(a.label,a.action,__file__,'publish')
        if a.write:
            need(a.action=='export','Only write a complete selection');(HERE/'TX6P5.json').write_text(json.dumps(doc,sort_keys=True,indent=2)+'\n')
        else:print(json.dumps(doc,sort_keys=True))
