"""Identify the next requested WM file and project queue demand, without loading it."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from crosscheck import raw_tx_room
from rom_asset import ARCHIVE, READBACK, digest, need

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SCRATCH = ROOT / '.local/npu-build-scratch/native-c2'
MT76 = SCRATCH / 'dec03-e5a5-tx3-audit/radio/mt76'
FILE = 'mediatek/mt7996/mt7996_wm.bin'
WM = '99020e57ff91fdee09b833f9d35f97ff70722d0ef32fa8b02f70c8d3c6f95592'


def demand(lengths, entries, outstanding):
    free = raw_tx_room(entries, outstanding)
    counts, first = [], None
    for i, size in enumerate(lengths):
        need(type(size) is int and size > 0, 'Empty or invalid WM region')
        count = (size + 4095) // 4096
        counts.append(count)
        if count > free and first is None:
            first = dict(region_index=i, chunk_one_based=free + 1)
        free = max(0, free - count)
    return dict(chunks_by_region=counts, total_chunks=sum(counts), first_without_space=first)


def identify(evidence):
    run = evidence['runs']['patch-release']['transfer']
    need(run['next_file'] == FILE and run['fwdl_consumer_idx'] == 0 and
         run['physical_completion'] is False, 'Not the qualified WM file request')
    ring = evidence['final_paths']['patch-release']['fwdl']
    need(raw_tx_room(ring['entries'], ring['outstanding']) == ring['room_without_retirement'],
         'FWDL capacity disagrees with qualified receipt')
    code = {'dma.c': 'ce9e6a95af1163addcacc061d4d1635a10de06a922f630e150349175f993d4de',
            'mcu.c': 'e0c3fc3323c0482afbd3a943676e5091e5832da4a1e2f711303183f886f4c79a',
            'mt7996/mcu.c': '7ce321020d0a41a1c58503cd448d69abfe520a4bbe00fd35cd938ab3504219f5'}
    need(all(digest(MT76 / name) == pin for name, pin in code.items()), 'Selected driver differs')
    tools = ROOT / '.build/merged-openwrt/staging_dir/host/bin'
    archive = SCRATCH / 'dec03-e5a5-audit/mt76-dl/mt76-2026.10.28~0936617d.tar.zst'
    member = 'mt76-2026.10.28~0936617d/firmware/mt7996/mt7996_wm.bin'
    need(digest(archive) == ARCHIVE, 'Wrong mt76 source archive')
    data = subprocess.check_output(['tar', '--use-compress-program=' + str(tools / 'zstd'),
                                    '-xOf', archive, member], timeout=60)
    need(sha256(data).hexdigest() == WM and data == (MT76 / 'firmware/mt7996/mt7996_wm.bin').read_bytes(),
         'Selected WM bytes differ')
    pkg = SCRATCH / 'ff3d-kmods-a/packages'
    need(digest(pkg / 'result.json') == READBACK, 'Wrong retained firmware package receipt')
    rec = json.loads((pkg / 'result.json').read_bytes())
    spec = rec['packages']['kmod-mt7996-firmware']
    apk = pkg / spec['archive']
    rel = 'lib/firmware/' + FILE
    need(rec['radio_firmware']['mt7996_wm.bin'] == dict(package='kmod-mt7996-firmware', path=rel, sha256=WM)
         and digest(apk) == spec['sha256'], 'Package does not bind the WM member')
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([tools / 'apk', '--no-network', '--allow-untrusted', 'extract', '--no-chown',
                        '--destination', tmp, apk], check=True, stdout=subprocess.DEVNULL, timeout=60)
        need((Path(tmp) / rel).read_bytes() == data, 'WM bytes differ in the actual APK')
    # mt7996_mcu_send_ram_firmware walks the packed region table before the trailer.
    n = data[-36 + 2]
    table = len(data) - 36 - n * 40
    need(n > 0 and table >= 0, 'Invalid WM region count')
    lengths = [struct.unpack_from('<I', data, table + i * 40 + 20)[0] for i in range(n)]
    need(sum(lengths) <= table, 'WM region ranges reach into the table')
    return dict(name=FILE, sha256=WM, file_bytes=len(data), source_archive=ARCHIVE,
                package_sha256=spec['sha256'], selected_driver=code, region_bytes=lengths,
                payload_bytes=sum(lengths), bytes_between_payload_and_table=table - sum(lengths),
                observed_prior_ring=ring, no_retirement_projection=demand(lengths, ring['entries'], ring['outstanding']),
                wm_transfer_observed=False, device_consumption_observed=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('output', type=Path)
    parser.add_argument('--evidence', type=Path, default=HERE / 'EVIDENCE.json')
    args = parser.parse_args()
    receipt = args.evidence.read_bytes()
    result = identify(json.loads(receipt))
    result['host_evidence_sha256'] = sha256(receipt).hexdigest()
    with args.output.open('x') as out:
        json.dump(result, out, indent=2)
        out.write('\n')
