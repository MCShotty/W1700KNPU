"""Identify only the three stock RAM files requested by the selected loader."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

from rom_asset import ARCHIVE,READBACK,digest,need
from wm_input import MT76,ROOT,SCRATCH

ORDER=('WM','DSP','WA')
PINS={'WM':'99020e57ff91fdee09b833f9d35f97ff70722d0ef32fa8b02f70c8d3c6f95592',
      'DSP':'7c4d3854fbac6a09b511a5894dbad84c1a09327d98732ddf078fe62a472d228d',
      'WA':'06106c918866c7ae3da47b27223da17030212a1a4adcb5c23871325291d06448'}
COUNTS={'WM':9,'DSP':6,'WA':3}
KINDS={'WM':0,'DSP':2,'WA':1}


def name(tag):
    need(tag in PINS,'Unknown RAM file')
    return 'mediatek/mt7996/mt7996_'+tag.lower()+'.bin'


def raw(tag):
    data=(MT76/'firmware/mt7996'/Path(name(tag)).name).read_bytes()
    need(sha256(data).hexdigest()==PINS[tag],'Wrong selected radio file')
    return data


def package_inputs():
    archive=SCRATCH/'dec03-e5a5-audit/mt76-dl/mt76-2026.10.28~0936617d.tar.zst'
    tools=ROOT/'.build/merged-openwrt/staging_dir/host/bin';pkg=SCRATCH/'ff3d-kmods-a/packages'
    need(digest(archive)==ARCHIVE and digest(pkg/'result.json')==READBACK,'Source or package receipt drift')
    rec=json.loads((pkg/'result.json').read_bytes())
    owners={tag:'kmod-mt7996-firmware'+('-common' if tag=='DSP' else '') for tag in ORDER}
    packages={}
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)
        for owner in sorted(set(owners.values())):
            spec=rec['packages'][owner];apk=pkg/spec['archive']
            need(digest(apk)==spec['sha256'],'Wrong firmware package: '+owner)
            packages[owner]=spec['sha256'];(dest/owner).mkdir()
            subprocess.run([tools/'apk','--no-network','--allow-untrusted','extract','--no-chown',
                            '--destination',dest/owner,apk],check=True,timeout=60,stdout=subprocess.DEVNULL)
        for tag in ORDER:
            rel='lib/firmware/'+name(tag);f=Path(rel).name
            member='mt76-2026.10.28~0936617d/firmware/mt7996/'+f
            need(rec['radio_firmware'][f]==dict(package=owners[tag],path=rel,sha256=PINS[tag]),
                 'Package member mismatch')
            data=subprocess.check_output(['tar','--use-compress-program='+str(tools/'zstd'),'-xOf',archive,member],timeout=60)
            need(data==raw(tag)==(dest/owners[tag]/rel).read_bytes(),'Archive, source and actual APK differ')
    return dict(source_archive=ARCHIVE,packages=packages,owners=owners,files=dict(PINS))
