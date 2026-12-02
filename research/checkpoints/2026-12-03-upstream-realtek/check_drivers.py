"""Independently compare the newly compiled r38721 driver objects with the verified r38719 kernel."""
from collections import Counter
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from qualify import HERE, ROOT, need, sha
sys.path.insert(0,str(HERE.parent/'2026-12-03-current-producer'))
import compare_objects as elf
import kernel_native as kernel
import producer_env as p

KERNEL='c68f9d9e2c24382b64eecb768131de10d8d2c5e6b25c0c4203c8dd0a8bbfd0ef'
LOCK='e4e47ec3301d06d1d557f33e3ad24ab255dc419daef8cb5620a6e35eb2c1b800'


def check(area,prior):
    doc,_=p.read_pinned(prior/'kernel-result.json',KERNEL)
    inp,_=p.read_pinned(prior/'inputs.json',doc['inputs_sha256'])
    need(doc['source_lock_sha256']==inp['source_lock_sha256']==p.LOCK_PIN and sha((ROOT/'firmware/source-lock.json').read_bytes())==LOCK,
         'Incorrect kernel source cohort')
    expected,_=p.read_pinned(HERE/'BUILD-CHECKS.json','077938a8a0129fdb52966d21eb780c524c2523867c1d8d03bdf467bf63cd5f8b')
    need(expected['source_lock_sha256']==LOCK and not expected['built_current_kernel'],'Wrong current configuration cohort')
    old=prior/'kbuild';new=area/'current-driver-compile-a/obj';src=area/'board-native/linux-airoha_an7581/linux-6.18.64'
    need((new/'source').resolve(strict=True)==src.resolve(strict=True) and sha((new/'.config').read_bytes())==
         expected['resolved_kernel_config_sha256']==inp['config_sha256'] and kernel.objects(old)==doc['composites'],'Kernel input drift')
    built=kernel.objects(new);rows={};tool=(p.HOST/p.TC_REL/'bin/aarch64-openwrt-linux-musl-objcopy').resolve(strict=True)
    need(tool.is_relative_to(p.HOST/p.TC_REL) and tool.is_file() and built.keys()==doc['composites'].keys() and
         sha(tool.read_bytes())=='607d5f9d8ec4903cc4bf859e6f4daa425c2d238aae38cb74acca1c87451bf418','Wrong driver or objcopy')
    log=(new.parent/'build.log').read_text()
    with TemporaryDirectory(dir=area) as tmp:
        for name,current in built.items():
            before=old/name;after=new/name
            need(before.stat().st_ino!=after.stat().st_ino and 'LD [M]  '+name in log and
                 current['checked_definitions']==doc['composites'][name]['checked_definitions'],'Not a new checked composite: '+name)
            a,ss,rr=elf.describe(before,inp['paths']['kernel'],old);b,tt,qq=elf.describe(after,src,new)
            diff={k for k in a if a[k]!=b[k]}
            need(a.keys()==b.keys() and diff<=elf.ALLOWED and Counter(ss)==Counter(tt) and rr==qq and
                 all(a[k][:4]==b[k][:4] for k in diff),'Unexpected ELF section or debug relocation change: '+name)
            stripped=[]
            for i,path in enumerate((before,after)):
                dest=Path(tmp)/(str(i)+Path(name).name)
                subprocess.run([tool,'--strip-debug',path,dest],check=True,timeout=40);stripped.append(dest.read_bytes())
            need(stripped[0]==stripped[1],'Non-debug driver content changed: '+name)
            rows[name]=dict(old_sha256=doc['composites'][name]['sha256'],sha256=current['sha256'],stripped_sha256=sha(stripped[1]),
                            compared_sections=len(a),debug_only_differences=sorted(diff),relocations=sum(map(len,rr.values())),
                            checked_definitions=current['checked_definitions'])
    return dict(source_lock_sha256=LOCK,predecessor_kernel_sha256=KERNEL,resolved_config_sha256=inp['config_sha256'],
                objcopy_sha256=sha(tool.read_bytes()),objects=rows,built_current_composites=True,
                built_current_kernel=False,linked_current_modules=False,world=False,hardware=False)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('area',type=Path);cli.add_argument('prior',type=Path)
    a=cli.parse_args();print(json.dumps(check(a.area,a.prior),indent=2))
