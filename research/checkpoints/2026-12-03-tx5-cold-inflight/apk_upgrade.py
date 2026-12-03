"""Compare equal-version and revised NPU archives using the actual offline APK solver."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def run(apk, before, equal, after, deps):
    if not (os.statvfs('/').f_flag & os.ST_RDONLY):
        raise ValueError('Use a read-only offline namespace and a private writable /tmp')
    def call(*args):
        r=subprocess.run([apk,'--no-network','--no-cache','--allow-untrusted',*args],
                         text=True,capture_output=True,timeout=60,check=False)
        if r.returncode:raise ValueError('apk failed: '+r.stderr[-600:]+r.stdout[-500:])
        return r.stdout
    name='airoha-en7581-mt7996-npu-firmware'
    pkgs=[json.loads(call('adbdump','--format','json',a))['info'] for a in (before,equal,after)]
    old,same,new=[p['version'] for p in pkgs]
    if not (old==same and all(p['name']==name and p['arch']=='aarch64_cortex-a53' for p in pkgs)
            and call('version','-t',old,new).strip()=='<'):
        raise ValueError('Mismatched package identity or version order')
    sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);root=d/'root';root.mkdir()
        def repo(label,package):
            at=d/label;at.mkdir();dest=at/'packages.adb';paths=[]
            for p in (package,*deps):
                local=at/p.name;shutil.copyfile(p,local);paths.append(local)
            call('mkndx','-o',dest,*paths);return dest
        prior,collision,upgrade=[repo(n,p) for n,p in [('a',before),('b',equal),('c',after)]]
        base=['--root',root,'--arch','aarch64_cortex-a53','--repositories-file','/dev/null']
        noscripts=['--no-scripts','--no-commit-hooks']
        call(*base,'--repository',prior,'add','--initdb','--usermode',*noscripts,name)
        manifest=root/'lib/firmware/airoha/w1700k-npu-pair.json';start=sha(manifest)
        unchanged=call(*base,'--repository',collision,'upgrade',*noscripts)
        if sha(manifest)!=start or 'Upgrading '+name in unchanged:
            raise ValueError('Same-version input unexpectedly replaced the installed manifest')
        upgraded=call(*base,'--repository',upgrade,'upgrade',*noscripts)
        selected=sha(manifest)
        if selected==start or 'Upgrading '+name not in upgraded or old not in upgraded or new not in upgraded:
            raise ValueError('Native solver did not upgrade the checked bundle: '+upgraded)
        return dict(name=name,before=old,collision=same,after=new,arch=pkgs[0]['arch'],
                    original_archive=sha(before),equal_version_archive=sha(equal),upgrade_archive=sha(after),
                    original_manifest=start,upgraded_manifest=selected,normal_upgrade_selected=True,
                    scripts_executed=False,board_modified=False)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for n in ('apk','before','equal','after'):cli.add_argument(n,type=Path)
    cli.add_argument('dependencies',nargs='+',type=Path)
    a=cli.parse_args();print(json.dumps(run(a.apk,a.before,a.equal,a.after,a.dependencies),indent=2))
