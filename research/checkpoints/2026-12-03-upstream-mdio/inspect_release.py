"""Inspect the published non-OC FIT in isolation; do not install it or execute anything from its rootfs."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'tools'))
from elftools.elf.elffile import ELFFile
from inspect_w1700k_snapshot import SYMBOLS
import npu_image
from verify_merged_image import board_identity,extract_fit_components,prop,sha

PIN='3ef0ae1ac0f583385613de255adede1c0b6acf20267de243abe846f658c3dc3c'
RELEASE='ubi2_2026.12.02_r38718-5f46dfd279'


def inspect(image,carrier):
    if not __debug__ or image.stat().st_size!=22774591 or sha(image)!=PIN:
        raise ValueError('Wrong or unchecked release image')
    with TemporaryDirectory() as tmp:
        selected,parts,files=extract_fit_components(image,Path(tmp))
        model,compat=board_identity(files['fdt'])
        def read(path):
            return subprocess.check_output(['unsquashfs','-processors','1','-mem','16M','-cat',files['rootfs'],path],timeout=30)
        release=read('etc/openwrt_release').decode('ascii').splitlines()
        if not {"DISTRIB_RELEASE='ubi2'","DISTRIB_REVISION='r38718-5f46dfd279'","DISTRIB_TARGET='airoha/an7581'"}.issubset(release):
            raise ValueError('SquashFS does not identify the expected build')
        modules={}
        for name,symbols in SYMBOLS.items():
            raw=read('lib/modules/6.18.64/'+name+'.ko')
            elf=ELFFile(io.BytesIO(raw))
            if elf['e_machine']!='EM_AARCH64':raise ValueError('Wrong module architecture')
            names={s.name for s in elf.get_section_by_name('.symtab').iter_symbols() if s['st_shndx']!='SHN_UNDEF'}
            modules[name]=dict(sha256=hashlib.sha256(raw).hexdigest(),defined={s:s in names for s in symbols})
        blobs={}
        for kind,original in [('rv32',npu_image.CODE_SHA),('data',npu_image.DATA_SHA)]:
            filename='en7581_MT7996_npu_'+kind+'.bin'
            raw=read('lib/firmware/airoha/'+filename)
            digest=hashlib.sha256(raw).hexdigest()
            for ref in ('ff3d7f0d5d02557c8fc15d4eda524de1f5f31bdf','5f46dfd279c001c0aee90711bfc967463a6c8d1d',
                        '2cca8e91438df69605814aafce128469f877afd3'):
                obj=ref+':package/firmware/linux-firmware/files/airoha/'+filename
                if raw!=subprocess.check_output(['git','-C',carrier,'show',obj]):
                    raise ValueError('Released payload differs from carrier at '+ref)
            blobs[kind]=dict(sha256=digest,bytes=len(raw),equals_original=digest==original,
                             original_sha256=original,matches_all_three_carrier_trees=True)
        return dict(release=RELEASE,release_source='5f46dfd279c001c0aee90711bfc967463a6c8d1d',fit_sha256=PIN,
                    asset_bytes=image.stat().st_size,selected=selected,components=parts,model=model,compatible=compat,
                    kernel='6.18.64',raw_pair=blobs,modules=modules,
                    npu_memory=prop(files['fdt'],'/soc/npu@1e900000','memory-region-names').split(),
                    project_image=False,board_tested=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('carrier_git',type=Path)
    args=p.parse_args();print(json.dumps(inspect(args.image,args.carrier_git),indent=2))
