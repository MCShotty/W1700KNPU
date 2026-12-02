"""Compare fresh board and radio preparations with the original pinned inventories; compile the W1700K DTB."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from qualify import HERE, ROOT, need, sha
sys.path.insert(0,str(ROOT/'tools'))
from npu_world_stream_host import capture
from verify_merged_image import board_configuration, board_identity

PREVIOUS='8fbdf6901b5dee2c97acab2edaae5d1ee521775e69f844d15966d273fb12fb7e'
LOCK='e4e47ec3301d06d1d557f33e3ad24ab255dc419daef8cb5620a6e35eb2c1b800'
FOLDERS={'kernel':'linux-6.18.64','backports':'mac80211-regular/backports-7.2','mt76':'mt76-2026.10.28~0936617d'}


def compare(area,previous,mt,board):
    ref=HERE.parent/'2026-12-03-upstream-mdio/EVIDENCE.json';lockfile=ROOT/'firmware/source-lock.json'
    need(__debug__ and sha(ref.read_bytes())==PREVIOUS and sha(lockfile.read_bytes())==LOCK,'Wrong source cohort')
    before=json.loads(ref.read_bytes())['prepared_native'];lock=json.loads(lockfile.read_bytes())
    build=ROOT/lock['build_directory'];dirs={k:(mt if k=='mt76' else board)/'linux-airoha_an7581'/v for k,v in FOLDERS.items()}
    details={};empty=hashlib.sha256(b'').hexdigest()
    with TemporaryDirectory(dir=area) as temp:
        tmp=Path(temp)
        for key,path in dirs.items():
            old=previous/(key+'-inputs.jsonl');new=tmp/(key+'-inputs.jsonl')
            pin=before['trees'][key]['after']
            need(sha(old.read_bytes())==pin['sha256'],'Wrong predecessor source roster: '+key)
            current=capture(path,new)
            def table(f):
                rows=[json.loads(l) for l in f.read_bytes().splitlines()];data=dict(rows)
                need(len(rows)==len(data),'Duplicate path in inventory');return data
            a,b=table(old),table(new);delta=sorted(n for n in a.keys()|b.keys() if a.get(n)!=b.get(n))
            stamps=[n for n in delta if re.fullmatch(r'\.prepared_[0-9a-f]{32}(?:_[0-9a-f]{32})?(?:_check)?',n)]
            added=[b[n] for n in stamps if n not in a];removed=[a[n] for n in stamps if n not in b]
            need(current['entries']==len(a)==len(b)==pin['entries'] and len(added)==len(removed) and
                 sorted(map(str,added))==sorted(map(str,removed)) and
                 all(r['kind']=='file' and r['sha256']==empty for r in added) and len(added)*2==len(stamps),
                 'Nonempty, modified or unpaired preparation stamp: '+key)
            others=sorted(set(delta)-set(stamps));need(others==(['compat_version'] if key=='backports' else []),
                                                        'Unexpected prepared change: '+key+' '+str(others[:12]))
            if others:
                row='compat_version';want='compat-wireless-7.2-20-r38721-merged-e5a5b349ed'
                actual=(path/row).read_bytes()
                need(actual.decode().strip()==want and a[row]['sha256']==sha(actual.replace(b'r38721-merged-e5a5b349ed',b'r38719-merged-2cca8e9143')) and
                     a[row]|{'sha256':sha(actual)}==b[row],'Backports changed beyond its version label')
            details[key]=dict(before=pin,after=current,renamed_empty_stamp_pairs=len(added),changed_other=others)
        dt=build/'target/linux/airoha/dts';kernel=dirs['kernel'];pp=tmp/'board.pp';dtb=tmp/'board.dtb'
        subprocess.run(['cpp','-nostdinc','-x','assembler-with-cpp','-I',dt,'-I',dt/'include','-I',kernel/'include','-I',
                        kernel/'scripts/dtc/include-prefixes','-undef','-D__DTS__','-o',pp,dt/'an7581-w1700k-ubi.dts'],check=True)
        subprocess.run(['dtc','-I','dts','-O','dtb','-@','-i',dt,'-o',dtb,pp],check=True,stderr=subprocess.PIPE)
        model,compat=board_identity(dtb);cfg=board_configuration(dtb,coherent_pool=True)
        active=dict(model=model,compatible=compat,sha256=sha(dtb.read_bytes()),opp_hz=cfg['cpu_opp_hz'],
                    pool_bytes=cfg['coherent_dma_pool']['pool_size'])
        need(active==before['board'],'W1700K device tree differs')
    return dict(source_lock_sha256=LOCK,prepared=details,board=active,kernel_linked_by_this_check=False,world=False,hardware=False)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for n in ('area','previous','mt76','board'):cli.add_argument(n,type=Path)
    a=cli.parse_args();print(json.dumps(compare(a.area,a.previous,a.mt76,a.board),indent=2))
