"""Read back the freshly prepared sources, disabled audio prerequisite, and both Airoha device trees."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from verify_sync import ROOT,PATHS,need
sys.path.insert(0,str(ROOT/'tools'))
from npu_world_stream_host import inventory
from verify_merged_image import board_configuration,board_identity,prop,sha

OLD_PROOF='8e2c86c494012922a3e72ecf25668b0b0fca1bf4518d6b29c29c5629065189dc'
AUDIO={'sound/soc/mediatek/common/mtk-afe-fe-dai.c','sound/soc/mediatek/common/mtk-base-afe.h'}
NATIVE={'kernel':'linux-6.18.64','backports':'mac80211-regular/backports-7.2','mt76':'mt76-2026.10.28~0936617d'}


def check(a,old,oldtree):
    doc=ROOT/'research/checkpoints/2026-12-02-upstream-band-bypass/EVIDENCE.json'
    need(__debug__ and sha(doc)==OLD_PROOF,'Wrong baseline or Python assertions disabled')
    e=json.loads(doc.read_bytes());lock=json.loads((ROOT/'firmware/source-lock.json').read_bytes())
    build=ROOT/lock['build_directory'];base=a/'native/linux-airoha_an7581'
    details={};empty=hashlib.sha256(b'').hexdigest()
    for key,folder in NATIVE.items():
        tables=[];identities=[]
        for src in (old,a):
            p=src/(key+'-inputs.jsonl')
            rows=[json.loads(x) for x in p.read_bytes().splitlines()]
            mapping=dict(rows);need(len(mapping)==len(rows),'Duplicate path in source inventory')
            tables.append(mapping);identities.append(dict(format='w1700k-tree-jsonl-v1',entries=len(rows),sha256=sha(p)))
        x,y=tables
        need(identities[0]==e['source_trees'][key]['after'] and identities[1]==inventory(base/folder),'Source table differs')
        changed=sorted(k for k in x.keys()|y.keys() if x.get(k)!=y.get(k))
        stamps=[k for k in changed if re.fullmatch(r'\.prepared_[0-9a-f]{32}(_[0-9a-f]{32})?(_check)?',k)]
        removed=[x[k] for k in stamps if k in x and k not in y]
        added=[y[k] for k in stamps if k in y and k not in x]
        need(len(removed)==len(added)==(2 if key=='mt76' else 1) and removed==added and
             all(f['kind']=='file' and f['sha256']==empty for f in added),'Nonempty or changed stamp metadata')
        remaining=set(changed)-set(stamps)
        want={'kernel':AUDIO,'backports':{'compat_version'},'mt76':set()}[key]
        need(remaining==want,'Unexpected native source change: '+key)
        details[key]=dict(before=identities[0],after=identities[1],non_stamp_paths=sorted(remaining),stamp_names=stamps)
    k=base/NATIVE['kernel'];dt=build/'target/linux/airoha/dts'
    cfg=(a/'kernel-config/.config').read_bytes()
    need(sha(a/'config-seed')==e['seed'] and hashlib.sha256(cfg).hexdigest()==e['kernel_config'] and
         b'# CONFIG_SOUND is not set' in cfg.splitlines(),'Changed selected kernel configuration')
    cv=base/NATIVE['backports']/'compat_version'
    need(cv.read_text().strip()=='compat-wireless-7.2-20-r38719-merged-2cca8e9143','Wrong backports build label')
    with TemporaryDirectory(dir=a) as temp:
        tmp=Path(temp)
        for n in AUDIO:
            f=tmp/n;f.parent.mkdir(exist_ok=True,parents=True)
            shutil.copy2(old/'native/linux-airoha_an7581/linux-6.18.64'/n,f)
        patchfile=build/PATHS['openwrt'][1]
        subprocess.run(['patch','--silent','--batch','--fuzz=0','--forward','-p1','-i',patchfile],cwd=tmp,check=True)
        need(all((tmp/n).read_bytes()==(k/n).read_bytes() and (tmp/n).stat().st_mode==(k/n).stat().st_mode for n in AUDIO),
             'The prepared audio delta did not reproduce')
        def compile_dts(sources,name,label,good):
            pp=tmp/(label+'.pp');out=tmp/(label+'.dtb')
            subprocess.run(['cpp','-nostdinc','-x','assembler-with-cpp','-I',sources,'-I',sources/'include','-I',k/'include',
                            '-I',k/'scripts/dtc/include-prefixes','-undef','-D__DTS__','-o',pp,sources/(name+'.dts')],check=True)
            res=subprocess.run(['dtc','-I','dts','-O','dtb','-@','-i',sources,'-o',out,pp],capture_output=True)
            need((res.returncode==0) is good,'Unexpected device tree compiler result: '+label)
            if not good:
                need(b'AN7583_MDIO0>' in pp.read_bytes() and b'an7583.dtsi:391.' in res.stderr and
                     b'syntax error' in res.stderr and not out.exists(),'Negative DTS failed for a different reason')
            return out
        board=compile_dts(dt,'an7581-w1700k-ubi','board',True)
        need(sha(board)==e['board_dtb']['sha256'],'W1700K DTB changed')
        config=board_configuration(board,coherent_pool=True)
        model,compat=board_identity(board)
        ante=oldtree/'target/linux/airoha/dts'
        compile_dts(ante,'an7583-evb-multievb','unfixed',False)
        sibling=compile_dts(dt,'an7583-evb-multievb','sibling',True)
        node=prop(sibling,'/__symbols__','scuclk');phandle=int(prop(sibling,node,'phandle','u'))
        resets=[]
        for i in range(2):
            mdio=prop(sibling,'/__symbols__',f'mdio_{i}')
            cells=list(map(int,prop(sibling,mdio,'resets','u').split()))
            need(cells==[phandle,23+i],'Incorrect MDIO reset provider or argument')
            resets.append(cells)
        return dict(trees=details,kernel_config_sha256=e['kernel_config'],config_seed_sha256=e['seed'],
                    sound_enabled=False,audio_patch_reproduced=True,board=dict(model=model,compatible=compat,sha256=sha(board),
                    opp_hz=config['cpu_opp_hz'],pool_bytes=config['coherent_dma_pool']['pool_size']),
                    sibling=dict(sha256=sha(sibling),mdio_resets=resets,predecessor_compile_rejected=True),
                    kernel_linked_by_this_check=False,world=False,hardware=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('audit','previous_audit','previous_checkout'):p.add_argument(key,type=Path)
    args=p.parse_args();print(json.dumps(check(args.audit.resolve(),args.previous_audit.resolve(),
                                              args.previous_checkout.resolve()),indent=2))
