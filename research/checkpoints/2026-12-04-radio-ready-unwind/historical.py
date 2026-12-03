"""Recheck a historic physical boot using only allowlisted generic image members and log fields."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import struct
import subprocess

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
CHECK = ROOT / 'research/checkpoints'
OLD = ROOT / '.local/flash-20260923'
SQUASH = ROOT / '.local/merge-nonoc-20260923/preflash-20260923/rootfs-1.bin'
MT = ROOT / '.local/npu-build-scratch/native-c2/dec03-e5a5-tx3-audit/radio/mt76'
SRC = '18eae4c7269bc753d8dd5e7bc47078593edfc171'
ARCHIVE = 'mt76-2026.09.01~01367e60'
OLD_SHA = '983ba810fd6947c9c05bc3ce79ff8e383255115cd0273837d9f4a93f3cbd04da'
FIT = '132a35c746e008345032d1c862ea1ace1ef7a27d87a3fd363b8225045554e670'
ROM = '12e3b4cbb49bd175f8ef9be82f2bb36af47c441a645cc0be790b1f979fbae400'
MARKER = re.compile(rb'\b(WM|DSP|WA) Firmware Version:\s*([A-Za-z0-9_.-]{1,16}),\s*Build Time:\s*([0-9]{14})\b')


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def member(name):
    return subprocess.check_output(['unsquashfs', '-processors', '1', '-cat', SQUASH, name], timeout=45)


def compiled_chain(data):
    elf = ELFFile(BytesIO(data))
    need(elf['e_machine'] == 'EM_AARCH64' and elf['e_type'] == 'ET_REL', 'Not the installed AArch64 module')
    sym = elf.get_section_by_name('.symtab')
    code = elf.get_section_by_name('.text').data()
    rel = {r['r_offset']: r for r in elf.get_section_by_name('.rela.text').iter_relocations()}
    def word(pc):
        return struct.unpack_from('<I', code, pc)[0]
    def target(pc, shift, bits):
        off = word(pc) >> shift & ((1 << bits) - 1)
        return pc + 4 * (off - (1 << bits) if off & (1 << (bits-1)) else off)
    def extent(name):
        s, = sym.get_symbol_by_name(name)
        return s['st_value'], s['st_value'] + s['st_size']
    def calls(pc, name):
        r = rel[pc]
        need(r['r_info_type'] == 283 and word(pc) >> 26 == 0x25 and sym.get_symbol(r['r_info_sym']).name == name,
             'Changed native call: ' + name)
    def literal(pc):
        r = rel[pc]
        section = elf.get_section(sym.get_symbol(r['r_info_sym'])['st_shndx'])
        need(section.name == '.rodata.str1.8', 'Expected a module string')
        return section.data()[r['r_addend']:].split(b'\0', 1)[0]
    def registration_reaches(block=None):
        # Calls return to the next instruction; only intraprocedural edges are followed.
        start, end = extent('mt7996_register_device')
        seen, todo = set(), [start]
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            need(start <= pc < end, 'Unexpected external registration branch')
            if pc == 0x2e38:
                return True
            seen.add(pc)
            w = word(pc)
            if pc in rel and rel[pc]['r_info_type'] == 283 and sym.get_symbol(rel[pc]['r_info_sym']).name == '__stack_chk_fail':
                continue
            if w == 0xd65f03c0:
                continue
            need(w & 0xfffffc1f != 0xd61f0000, 'Unsupported computed jump in registration')
            if w >> 26 == 5:
                todo.append(target(pc, 0, 26))
                continue
            if w & 0xff000010 == 0x54000000 or w & 0x7e000000 == 0x34000000:
                todo.append(target(pc, 5, 19))
            elif w & 0x7e000000 == 0x36000000:
                todo.append(target(pc, 5, 14))
            if block != pc:
                todo.append(pc + 4)
        return False

    for pc, name in ((0x3d0, 'mt7996_register_device'), (0x2814, 'mt7996_mcu_init'),
                     (0x106e0, 'mt7996_mcu_init_firmware'), (0xffac, '____mt76_poll_msec'),
                     (0x1058c, '_dev_err'), (0x2d18, 'mt76_register_device'),
                     (0x2e38, 'mt7996_init_debugfs'), (0x1baac, 'debugfs_create_file_full')):
        calls(pc, name)
    # MT7996 (not 7993): mask and target 7 at 0xe00f0, timeout 1000 ms, tick 10 ms.
    words = [0x528000e3, 0x52801e01, 0xaa1303e0, 0x72a001c1, 0x52800145, 0x52807d04, 0x528000e2]
    need(literal(0xff68) == b'WA' and literal(0xff48) == b'mediatek/mt7996/mt7996_wa.bin' and
         word(0xff7c) == 0x35001440 and word(0xff84) == 0x528f3260 and word(0xff88) == 0x6b41401f and
         word(0xff8c) == 0x540020e0 and literal(0x10580) == b'Timeout for initializing firmware\n',
         'Wrong WA variant, chip selection or error string')
    need([word(0xff90+4*i) for i in range(7)] == words and word(0xffb0) == 0x36002e60 and
         target(0xffb0, 5, 14) == 0x1057c and word(0x10584) == 0x12800094 and
         word(0x10594) >> 26 == 5 and target(0x10594, 0, 26) == 0x101b4 and
         word(0x101b4) == 0x2a1403e0 and word(0x101c0) == word(0x106e8) == 0xd65f03c0,
         'Changed firmware-state error path')
    need(word(0x281c) == 0x350031e0 and word(0x2d20) == 0x350009c0 and registration_reaches() and
         not registration_reaches(0x281c) and not registration_reaches(0x2d20),
         'Debugfs no longer requires successful MCU and device registration')
    for pc, typ in ((0x1baa4, 275), (0x1baa8, 277)):
        r = rel[pc]
        need(r['r_info_type'] == typ and literal(pc) == b'npu_state', 'Wrong debugfs file')
    return dict(section='.text', ready_poll='0xffac', error=-5, mcu_check='0x281c', mt76_check='0x2d20',
                driver_debugfs_call='0x2e38', npu_state_create='0x1baac',
                success_edges_individually_required=True)


def inspect():
    historical = json.loads((CHECK / '2026-09-23-nonoc-merge/image.json').read_bytes())
    boot = json.loads((CHECK / '2026-09-23-nonoc-flash/summary.json').read_bytes())
    current = json.loads((CHECK / '2026-12-04-wm-stream/EVIDENCE.json').read_bytes())
    need(boot['fit_readback_matches'] is True and boot['source_commit'] == SRC and
         boot['image_sha256'] == historical['sha256'] == FIT and boot['board'] == 'gemtek,w1700k-ubi'
         and boot['kernel'] == '6.18.52' and boot['wifi_virtual_interfaces_active'] == 0, 'Wrong historic boot')
    rootfs, = [c for c in historical['components'] if c['name'] == 'rootfs-1' and c['type'] == 'filesystem']
    need(digest(SQUASH.read_bytes()) == rootfs['sha256'], 'Retained root filesystem differs from inspected FIT')
    old_archive = ROOT / '.build/openwrt/dl' / (ARCHIVE + '.tar.zst')
    patch = subprocess.check_output(['git', '-C', ROOT, 'show', SRC + ':firmware/patches/openwrt.patch'])
    need(digest(old_archive.read_bytes()) == OLD_SHA and ('+PKG_MIRROR_HASH:=' + OLD_SHA).encode() in patch,
         'Wrong old package archive')
    assets, dates = {}, {}
    for tag, expected in {'ROM_PATCH': ROM, **current['assets']['files']}.items():
        name = 'mt7996_' + tag.lower() + '.bin'
        rel = 'firmware/mt7996/' + name
        frozen = subprocess.check_output(['tar', '--use-compress-program=' + str(
            ROOT/'.build/merged-openwrt/staging_dir/host/bin/zstd'), '-xOf', old_archive, ARCHIVE + '/' + rel], timeout=45)
        raw = member('lib/firmware/mediatek/mt7996/' + name)
        need(raw == frozen == (MT/rel).read_bytes() and digest(raw) == expected == historical['wifi_firmware_sha256'][name],
             'Historic filesystem, archives or selected input differ: ' + name)
        assets[name] = dict(bytes=len(raw), sha256=expected)
        if tag != 'ROM_PATCH':
            tail = raw[-36:]
            version, stamp = (tail[7:17].rstrip(b'\0').decode('ascii'), tail[17:32].rstrip(b'\0').decode('ascii'))
            need(stamp == current['source'][tag]['build_date'], 'Wrong current build date')
            dates[tag] = (version, stamp)
            assets[name].update(build_time=stamp, version=version)
    listing = subprocess.check_output(['unsquashfs', '-processors', '1', '-ls', SQUASH,
                                       'lib/firmware/mediatek/mt7996'], text=True, timeout=45)
    variants = [Path(line).name for line in listing.splitlines()
                if re.search(r'/mt7996_(?:rom_patch|wm|dsp|wa)(?:_|\.)', line)]
    need(sorted(variants) == sorted(assets), 'Unaccounted radio image variant')
    serial, dmesg, final = ((OLD/n).read_bytes() for n in ('serial-boot.log', 'dmesg-after.txt', 'dmesg-final.txt'))
    need(dmesg == final and digest(dmesg) == '7dd9df45350bd908b938be5c073d5136613d24cb1126a983a722d4c2287a3a1e'
         and digest(serial) == 'dbf0ca19f61743b92c88d68fcf94639ebd097f0192258f19280d52be04f53ab5',
         'Wrong historic boot capture')
    for capture in (serial, dmesg):
        safe = capture.replace(b'\0', b'')
        need(list(MARKER.findall(safe)) == [(k.encode(), *[x.encode() for x in dates[k]]) for k in ('WM','DSP','WA')]
             and b'Timeout for initializing firmware' not in safe, 'Historic markers differ')
    need(b'[14c3:7990]' in serial and b'[14c3:7991]' in serial, 'Wrong historical PCI pair')
    npu = json.loads((OLD / 'npu-after.json').read_bytes())['npu']
    need(npu['debugfs_path'] == '/sys/kernel/debug/ieee80211/phy0/mt76/npu_state' and
         npu['runtime_state'] == boot['npu']['runtime_state'] == 'provider-attached' and
         all(npu[k] is True for k in ('provider_attached','ppe_attached','compiled_support')), 'No registered PHY')
    mod = member('lib/modules/6.18.52/mt7996e.ko')
    need(digest(mod) == historical['selected_modules']['mt7996e.ko']['sha256'] ==
         boot['installed_module_sha256']['mt7996e.ko'], 'Not the module measured on the running board')
    core = member('lib/modules/6.18.52/mt76.ko')
    need(digest(core) == historical['selected_modules']['mt76.ko']['sha256'] == boot['installed_module_sha256']['mt76.ko'],
         'Wrong installed mt76 core')
    elf = ELFFile(BytesIO(core))
    poll, = elf.get_section_by_name('.symtab').get_symbol_by_name('____mt76_poll_msec')
    text = elf.get_section_by_name('.text').data()
    body = text[poll['st_value']:poll['st_value']+poll['st_size']]
    # Indirect bus read, mask/compare, mismatch to delay, and the two native bool returns.
    need(all(struct.unpack_from('<I', body, off)[0] == op for off, op in
             ((0x74, 0xd63f0080), (0x78, 0x0a180000), (0x80, 0x6b17001f), (0x84, 0x54fffe21),
              (0x8c, 0x52800020), (0xa8, 0x52800000))), 'Different poll helper')
    return dict(revision=boot['revision'], kernel=boot['kernel'], board=boot['board'], fit=FIT,
                rootfs=rootfs['sha256'], source_archive=OLD_SHA, mt7996e=digest(mod), mt76=digest(core), files=assets,
                same_boot_markers=['WM', 'DSP', 'WA'], duplicated_dmesg=True, other_packaged_variants=False,
                debugfs=npu['debugfs_path'],
                binary=compiled_chain(mod), hardware_ready_inferred=True, direct_ready_register_capture=False,
                runtime_radio_file_hashes_measured=False, tx6p2_hardware=False, client_traffic=False)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path)
    args = p.parse_args()
    report = json.dumps(inspect(), indent=2) + '\n'
    if args.out:
        with args.out.open('x') as f:
            f.write(report)
    else:
        print(report, end='')
