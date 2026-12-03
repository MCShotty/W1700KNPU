"""Inspect the world's own selected FIT, kernel, NPU pair, five packaged modules and wireless userspace."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
from world_inputs import ROOT, digest, known, need
from world_tree import selected
sys.path.insert(0,str(ROOT/'tools'))
from verify_merged_image import KMOD_OBJCOPY_ARGS, board_configuration, board_identity, extract_fit_components, prop

MOD={'airoha_npu':('linux-6.18.64','drivers/net/ethernet/airoha/airoha_npu.ko'),
     'airoha-eth':('linux-6.18.64','drivers/net/ethernet/airoha/airoha-eth.ko'),
     'mt76':('mt76-2026.10.28~0936617d','mt76.ko'),'mt76-connac-lib':('mt76-2026.10.28~0936617d','mt76-connac-lib.ko'),
     'mt7996e':('mt76-2026.10.28~0936617d','mt7996/mt7996e.ko')}
REQUIRED={'wpad-openssl','luci-base','luci-mod-network','luci-app-adblock','adblock','airoha-en7581-mt7996-npu-firmware',
          'kmod-airoha-npu','kmod-airoha-eth','kmod-mt7996e','iw','wifi-scripts','wireless-regdb'}


def inspect(run,pair):
    lock,dirname,_=selected()
    return inspect_selected(run,pair,lock,dirname,(ROOT/'firmware/overlay/openwrt/version').read_text().strip())


def inspect_selected(run,pair,lock,dirname,revision,*,image_check=None):
    out=run/'artifacts/targets/airoha/an7581';profiles=out/'profiles.json'
    doc=json.loads(profiles.read_bytes());board=doc['profiles']['gemtek_w1700k-ubi']
    need(doc['target']=='airoha/an7581' and doc['linux_kernel']['version']==lock['kernel']=='6.18.64' and
         doc['version_code']==revision,'Wrong built release')
    entry,=(e for e in board['images'] if e['type']=='sysupgrade')
    need(Path(entry['name']).name==entry['name'] and entry['name'].endswith('.itb'),'Wrong sysupgrade entry')
    image=known(out/entry['name'],entry['sha256'])
    platform=run/'objects/target-aarch64_cortex-a53_musl/linux-airoha_an7581'
    k=platform/'linux-6.18.64';need(k.resolve(strict=True)==k,'Wrong generated kernel tree')
    with TemporaryDirectory(dir=run) as tmp:
        tmp=Path(tmp);config,parts,files=extract_fit_components(image,tmp);dt=files['fdt']
        boardinfo=board_configuration(dt,coherent_pool=True);model,compat=board_identity(dt)
        stem=prop(dt,'/soc/npu@1e900000','memory-region-names').split()
        need('gemtek,w1700k-ubi' in compat.split() and len(stem)==len(set(stem))==6 and
             boardinfo['coherent_dma_pool']['pool_size']==16<<20 and len(boardinfo['cpu_opp_hz'])==15 and
             max(boardinfo['cpu_opp_hz'])==1_200_000_000 and prop(dt,'/soc/npu@1e900000','status')=='okay',
             'Wrong selected device tree or clock/pool bounds')
        need(gzip.decompress(files['kernel'].read_bytes())==(k/'arch/arm64/boot/Image').read_bytes(),'FIT did not select the world kernel')
        def read(name):
            return subprocess.check_output(['unsquashfs','-processors','1','-mem','16M','-cat',files['rootfs'],name],timeout=120)
        for n,pin in pair.items():need(hashlib.sha256(read('lib/firmware/airoha/'+n)).hexdigest()==pin,'Wrong packaged firmware: '+n)
        installed={}
        for block in read('lib/apk/db/installed').decode().split('\n\n'):
            rows={}
            for line in block.splitlines():
                if line.startswith(('P:','V:')):rows[line[0]]=line[2:]
            if 'P' in rows:
                need(rows['P'] not in installed and 'V' in rows,'Duplicate/incomplete installed package')
                installed[rows['P']]=rows['V']
        need(REQUIRED<=installed.keys() and revision.encode() in read('etc/openwrt_release'),'Installed package set/release incomplete')
        wpad=read('usr/sbin/wpad');elf=ELFFile(io.BytesIO(wpad))
        libs=[t.needed for t in elf.get_section_by_name('.dynamic').iter_tags('DT_NEEDED')]
        need(elf['e_machine']=='EM_AARCH64' and any(l.startswith('libssl.so') for l in libs) and
             any(l.startswith('libcrypto.so') for l in libs),'Wrong wpad backend')
        # The tool is produced by this world, not borrowed from the earlier native kernel producer.
        stage=run/'upper'/dirname/'staging_dir';tc,=stage.glob('toolchain-aarch64_cortex-a53*')
        exe=(tc/'bin/aarch64-openwrt-linux-musl-objcopy').resolve(strict=True)
        need(exe.is_relative_to(tc) and exe.is_file(),'Wrong world objcopy')
        mods={}
        for name,(sub,rel) in MOD.items():
            raw=platform/sub/rel;need(raw.resolve(strict=True)==raw,'Wrong module path')
            target=tmp/(name+'.ko');subprocess.run([exe,*KMOD_OBJCOPY_ARGS,raw,target],check=True,timeout=90)
            pin=hashlib.sha256(read('lib/modules/'+lock['kernel']+'/'+name+'.ko')).hexdigest()
            need(pin==digest(target),'Rootfs module is not the world module: '+name)
            mods[name]=dict(linked_sha256=digest(raw),packaged_sha256=pin)
        audit=image_check(run,doc,image,files['rootfs'],installed,mods,tmp) if image_check else None
    result=dict(image=image.name,image_sha256=digest(image),bytes=image.stat().st_size,profiles_sha256=digest(profiles),
                revision=revision,fit_config=config,fit_components=parts,board=model,compatible=compat,memory_regions=stem,
                modules=mods,checked_pair=pair,installed_packages=len(installed),
                selected_packages={k:installed[k] for k in sorted(REQUIRED)},wpad_sha256=hashlib.sha256(wpad).hexdigest(),
                wpad_needed=libs,hardware=False,boot_tested=False)
    if image_check:result['rootfs_audit']=audit
    return result
