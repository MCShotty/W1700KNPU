#!/usr/bin/env python3
"""Compare a downloaded W1700K OpenWrt sysupgrade FIT to its profile and the checked inputs."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess

def _unsquashfs_extra_flags():
    h = subprocess.run(['unsquashfs', '-help'], capture_output=True, text=True)
    txt = (h.stdout or '') + (h.stderr or '')
    out = []
    if '-mem' in txt:
        out += ['-mem', '16M']
    if '-strict-errors' in txt:
        out += ['-strict-errors']
    return out
import tempfile

from elftools.elf.elffile import ELFFile
import npu_image
from verify_merged_image import board_identity, extract_fit_components, prop, sha

SYMBOLS = {
    'mt76': ('mt76_npu_init', 'mt76_npu_rx_queue_init', 'mt76_npu_rx_poll',
             'mt76_npu_net_setup_tc', 'mt76_npu_alloc_queue_mem'),
    'mt7996e': ('mt7996_npu_hw_init', 'mt7996_npu_hw_stop', 'mt7996_npu_rx_queues_init',
                'mt7996_npu_rro_reset_join'),
}


def inspect(profiles, image):
    if not __debug__:
        raise ValueError('FIT verification requires Python assertions enabled')
    catalog = json.loads(profiles.read_bytes())
    board = catalog['profiles']['gemtek_w1700k-ubi']
    upgrade, = [item for item in board['images'] if item['type'] == 'sysupgrade']
    kernel = catalog['linux_kernel']['version']
    if (catalog['target'] != 'airoha/an7581' or not re.fullmatch(r'\d+\.\d+\.\d+', kernel)
            or image.name != upgrade['name'] or sha(image) != upgrade['sha256']):
        raise ValueError('Image, kernel or target does not match the W1700K sysupgrade profile')
    with tempfile.TemporaryDirectory() as tmp:
        selected, _, bodies = extract_fit_components(image, Path(tmp))
        dtb = bodies['fdt']
        model, _ = board_identity(dtb)
        def read(path):
            return subprocess.check_output(['unsquashfs', '-processors', '1',*_unsquashfs_extra_flags(),
                                            '-cat', bodies['rootfs'], path])
        pair, modules = {}, {}
        for kind, pin in (('rv32', npu_image.CODE_SHA), ('data', npu_image.DATA_SHA)):
            blob = read(f'lib/firmware/airoha/en7581_MT7996_npu_{kind}.bin')
            digest = hashlib.sha256(blob).hexdigest()
            pair[kind] = dict(sha256=digest, bytes=len(blob), matches_checked_original=digest == pin)
        for name, names in SYMBOLS.items():
            raw = read(f'lib/modules/{kernel}/{name}.ko')
            elf = ELFFile(io.BytesIO(raw))
            if elf['e_machine'] != 'EM_AARCH64':
                raise ValueError(f'Unexpected architecture for {name}')
            table = elf.get_section_by_name('.symtab')
            defined = {sym.name for sym in table.iter_symbols() if sym['st_shndx'] != 'SHN_UNDEF'}
            modules[name] = dict(sha256=hashlib.sha256(raw).hexdigest(),
                                 defined={symbol: symbol in defined for symbol in names})
        node = '/soc/npu@1e900000'
        return dict(model=model, revision=catalog['version_code'], kernel=kernel,
                    fit_sha256=upgrade['sha256'], configuration=selected['name'], modules=modules,
                    npu_status=prop(dtb,node,'status'), npu_memory_names=prop(dtb,node,'memory-region-names').split(),
                    txbufid_reg=prop(dtb,'/reserved-memory/npu-txbufid@90c00000','reg','x'),
                    device_packages=board['device_packages'], original_pair=pair, hardware_tested=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profiles', type=Path)
    parser.add_argument('image', type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect(args.profiles, args.image), sort_keys=True, indent=2))
