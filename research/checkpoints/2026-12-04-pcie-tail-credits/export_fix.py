"""Materialize the complete tx6p3 export in temporary overlays; do not build or flash an image."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess

import build_radio_fix as f
p=f.retire.pkg;root=f.ROOT
LOCK='761a11a9ce8e4ed27de132169847d44bd588004c2b63c740d786ec7dae9fddba'
PARENT='cd0502b0667778d3c6a8d9b14ebfbfe0f568cac8'
OLD='644bab4d1a756a99484ce1842a1834a3f3379b8bf78e6814400061e758c3c1ee'


def inner(out):
    os.umask(0o022);os.environ.pop('STAGING_DIR',None)
    os.environ.update(PATH=f'{p.TC}/bin:{p.HOST}/bin:/usr/local/bin:/usr/bin:/bin',SOURCE_DATE_EPOCH='1793145600')
    src=root/'firmware/source-lock.json';raw=p.git(root,'show',PARENT+':firmware/source-lock.json')
    f.need(f.sha(src)==LOCK and sha256(raw).hexdigest()==OLD,'Unexpected source-lock revisions')
    a,b=json.loads(raw),json.loads(src.read_bytes());changes=lambda x:{r['path']:r for r in x['openwrt']['changed_files']}
    old,new=changes(a),changes(b);key=p.PKG+'/patches/'+f.PATCH.name
    d={k for k in old.keys()|new.keys() if old.get(k)!=new.get(k)}
    f.need(d=={key,p.PKGPATH,'version'} and all(a[k]==b[k] for k in a if k not in ('openwrt','build_directory','snapshot'))
           and all(a['openwrt'][k]==b['openwrt'][k] for k in a['openwrt'] if k!='changed_files'),'Unrelated selection drift')
    pkg=json.loads((f.AREA/'rro-apk-b/package.json').read_bytes());module=json.loads((f.AREA/'rro-fix-a/module.json').read_bytes())
    f.need(new[key]['sha256']==f.sha(f.PATCH)==module['patch'] and pkg['candidate']['module']==module['module'] and
           new[p.PKGPATH]['sha256']==pkg['recipe_sha256'],'Export is not the module/package that passed')
    for path in (f.retire.PATCH,f.PATCH):shutil.copyfile(path,p.PREP/p.PKG/'patches'/path.name)
    export=p.materialize(b)
    f.need(f.sha(p.PREP/p.PKGPATH)==pkg['recipe_sha256'] and (p.PREP/'version').read_text().strip().endswith('-tx6p3'),
           'Different selected package or revision')
    doc=dict(source_lock=LOCK,parent_lock=OLD,changed_export_files=sorted(d),module=module,packages=pkg,export=export,
        firmware_pair_unchanged=a['checked_npu_pair']==b['checked_npu_pair'],full_fit=False,physical=False)
    (out/'export.json').write_text(json.dumps(doc,sort_keys=True,indent=2)+'\n')


def launch(label):
    import re
    f.need(re.fullmatch('rro-export-[a-z0-9]+',label),'Invalid export label');f.retire.space()
    f.need(shutil.disk_usage('/mnt/c').free>(40<<30)+(24<<20),'Insufficient scratch reserve')
    out=f.AREA/label;out.mkdir(mode=0o700)
    cmd=['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev',
         '--size',str(192<<20),'--tmpfs','/tmp','--overlay-src',p.PREP,'--tmp-overlay',p.PREP,
         '--overlay-src',p.KBUILD,'--tmp-overlay',p.KBUILD,'--ro-bind',p.ABI,p.KBUILD/'.vermagic','--bind',out,out,
         '--chdir',root,'/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/bin:/bin',
         'PYTHONPATH='+':'.join(str(root/q) for q in ('tools','tests','tests/npu','.local/npu-reset/python-lib')),
         '/usr/bin/python3','-B',__file__,label,'--inner']
    with (out/'check.log').open('xb') as fd:subprocess.run(cmd,check=True,stdout=fd,stderr=subprocess.STDOUT)
    return (out/'export.json').read_text()


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('label');ap.add_argument('--inner',action='store_true')
    ap.add_argument('--write',action='store_true');a=ap.parse_args()
    if a.inner:inner(f.AREA/a.label)
    else:
        data=launch(a.label)
        if a.write:(f.HERE/'TX6P3.json').write_text(data)
        else:print(data,end='')
