"""Identify the selected vendor patch locally; never export its payload."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from rom_layout import inspect_patch

NAME = 'mediatek/mt7996/mt7996_rom_patch.bin'
PIN = '12e3b4cbb49bd175f8ef9be82f2bb36af47c441a645cc0be790b1f979fbae400'
ARCHIVE = '3a3844097e66021f21f0ec8508cb740ef6536a2243f74c47fd5a898edb26839f'
READBACK = '718a85dc543e249ca0694099b1a933cc8391250ba87a4ffc236602cd57a84801'


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def need(ok,why):
    if not ok: raise ValueError(why)


def selected_asset(root,scratch):
    src=scratch/'dec03-e5a5-audit/mt76-dl/mt76-2026.10.28~0936617d.tar.zst'
    hostbin=root/'.build/merged-openwrt/staging_dir/host/bin'
    member='mt76-2026.10.28~0936617d/firmware/mt7996/mt7996_rom_patch.bin'
    selected=scratch/'dec03-e5a5-tx3-audit/radio/mt76/firmware/mt7996/mt7996_rom_patch.bin'
    need(digest(src)==ARCHIVE and digest(selected)==PIN,'Wrong selected radio archive')
    raw=subprocess.check_output(['tar','--use-compress-program='+str(hostbin/'zstd'),'-xOf',src,member],timeout=60)
    package=scratch/'ff3d-kmods-a/packages'
    need(digest(package/'result.json')==READBACK,'Wrong retained package receipt')
    r=json.loads((package/'result.json').read_bytes())
    section=r['radio_firmware']['mt7996_rom_patch.bin'];spec=r['packages']['kmod-mt7996-firmware']
    apk=package/spec['archive']
    need(section==dict(package='kmod-mt7996-firmware',path='lib/firmware/'+NAME,sha256=PIN) and
         digest(apk)==spec['sha256'],'Wrong radio firmware package')
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([hostbin/'apk','--no-network','--allow-untrusted','extract','--no-chown','--destination',tmp,apk],
                       stdout=subprocess.DEVNULL,check=True,timeout=60)
        need(raw==selected.read_bytes()==(Path(tmp)/section['path']).read_bytes(),'Radio patch source and APK disagree')
    meta=inspect_patch(raw)
    need(meta['sha256']==PIN and meta['n_region']>0,'Unexpected selected patch')
    return raw,dict(name=NAME,archive=ARCHIVE,member=member,retained_apk=spec['sha256'],layout=meta)


def mode_for(key):
    sec=key>>24
    if key==0xffffffff or sec==0: return 1<<31
    idx=(key if sec==1 else key>>8)&0xff
    return (1<<31)|9|((idx&3)<<1)
