#!/usr/bin/env python3
"""Compile and assemble the checked native pair. Does not package or flash it."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tests/npu'))
import npu_image as image
import tx8_candidate
import test_bootstrap_v2_composition as composition
import test_cold_page_native as pages
import test_rx_stats as stats
import test_cold_packet_native as packets
import tx_wire_native as tx
import descriptor_wire_native as descriptor
import tx_buffer_wire_native as txbuf
import rx_event_wire_native as rx_event
import txdone_wire_native as desc10
import rx_pcie_wire_native as rx_pcie
import pcie_tail_wire_native as pcie_tail
import inode_wire_native as inode
import test_startup_native as startup
import test_admission_native as admission
from test_barrier_workers import SITES as WORKER_SITES
from test_barrier_core5 import SITES as CORE5_SITES


def source_inputs(*, rx_publish=False, tx8=False, cdm4=False):
    sources = {Path(__file__), ROOT / 'tools/npu_image.py',
               ROOT / 'tests/npu/rro-wire-native-abi.h'}
    if tx8:
        sources.add(composition.TX8_TXBUF_PATCH)
    if cdm4:
        sources.update(ROOT / 'firmware/npu/cdm4' / n for n in ('entry.S', 'submit.S', 'handoff.c', 'entry.ld'))
        sources.add(ROOT / 'firmware/tx8/airoha_tx8_cdm4.h')
    if rx_publish:
        sources.update(ROOT / 'firmware/npu' / f for f in ('rx-publish.S', 'rx-publish.ld'))
    for directory, patterns in ((ROOT / 'firmware/npu', ('*.c', '*.h')),
                                (ROOT / 'tests/npu', ('*.c', '*.S', '*.ld'))):
        for pattern in patterns:
            sources.update(directory.glob(pattern))
    sources.update(Path(module.__file__).resolve() for module in list(sys.modules.values())
                   if getattr(module, '__file__', None) and Path(module.__file__).resolve().is_relative_to(ROOT / 'tests/npu'))
    return {str(path.relative_to(ROOT)): image.sha(path.read_bytes()) for path in sorted(sources)}


def hook_plan(code, components):
    symbols = {name: image.symbols(path) for name, path in components.items()}
    hooks = {}
    def put(site, component, symbol=None, before=None, length=4, rd=0, target=None):
        actual = code[site - image.CODE:site - image.CODE + length].hex()
        if before is not None:
            image.require(actual == before, 'profile-preimage')
        hooks[site] = dict(site=site, component=component, symbol=symbol,
                           before=actual, target=target if target is not None else symbols[component][symbol], rd=rd)
    for site, (name, expected) in {**startup.SITES, **admission.HOOKS,
                                  0x84003f2e: ('npu_emulation_mailbox_register', 'eff06fb2')}.items():
        put(site, 'base', name, expected)
    for site, (hart, kind, expected, *_) in WORKER_SITES.items():
        put(site, 'base', f'gate_core{hart}_{kind}', expected)
    for site, (name, expected) in CORE5_SITES.items():
        put(site, 'base', name, expected)
    put(0x840053a6, 'base', 'npu_emulation_gdma_copy', '93174500')
    if 'cold-rings' in components:
        put(image.COLD_RING_CALL, 'cold-rings', 'w1700k_cold_ring_gate', 'ef10804b', rd=1)
    if 'cdm4' in components:
        put(image.CDM4_SITE, 'cdm4', image.CDM4_SYMBOL, image.CDM4_BEFORE, rd=1)
    if 'rx-publish' in components:
        put(image.RX_PUBLISH_SITE, 'rx-publish', image.RX_PUBLISH_SYMBOL, image.RX_PUBLISH_BEFORE)
    reset, allocator = composition.reset, composition.allocator
    put(reset.CALL, 'reset', 'npu_emulation_allocator_reset_prepare', reset.PREIMAGES[reset.CALL], rd=1)
    put(reset.SKIP, 'reset', before=reset.PREIMAGES[reset.SKIP], target=0x840052e4)
    put(allocator.GETTER, 'allocator', 'npu_emulation_allocator_startup_dispatch', '13070008')
    for site, (kind, expected) in composition.bridge.GUARDS.items():
        put(site, 'bridge', 'npu_emulation_bridge_' + kind + '_guard', expected)
    for site, (name, expected) in composition.txdone.SITES.items():
        put(site, 'txdone', name, expected)
    for offset, (symbol, expected) in image.TXDONE_RETURN.items():
        put(image.CODE + offset, 'txdone', symbol, expected, length=len(bytes.fromhex(expected)))
    for site, (name, _) in composition.order.SITES.items():
        put(site, 'order', 'npu_emulation_ring_' + name)
    for site, name in composition.headers.SITES.items():
        put(site, 'headers', 'npu_emulation_' + name)
    for site, name in composition.egress.SITES.items():
        put(site, 'egress', 'npu_emulation_egress_' + name)
    for site, name in composition.packets.SITES.items():
        put(site, 'packets', 'npu_emulation_srv6_' + name)
    for component, sites in (('cold-pages', pages.SITES), ('rx-stats', stats.SITES),
                             ('cold-packets', packets.SITES), ('cold-tx', tx.SITES),
                             ('cold-descriptor', descriptor.SITES)):
        for site, name in sites.items():
            put(site, component, name, length=6 if site == packets.GETTER else 4)
    for site, name in txbuf.SITES.items():
        put(site, 'cold-tx-buffer', name, length=txbuf.WIDTHS.get(site, 4))
    for site, name in rx_event.SITES.items():
        put(site, 'cold-rx-event', name)
    for site, name in desc10.SITES.items():
        put(site, 'cold-txdone', name, length=desc10.WIDTHS.get(site, 4))
    for site, name in rx_pcie.SITES.items():
        put(site, 'cold-rx-pcie', name)
    for site, name in pcie_tail.SITES.items():
        put(site, 'cold-pcie-tail', name, length=pcie_tail.WIDTHS.get(site, 4))
    for site, name in inode.SITES.items():
        put(site, 'cold-inode', name)
    return sorted(hooks.values(), key=lambda row: row['site'])


def build_cold_rings(destination, base, *, tx8=False, revision='r5'):
    path = destination / 'cold-ring-gate.elf'
    lld = shutil.which('ld.lld') or ROOT / '.local/npu-barrier/lld/usr/lib/llvm-21/bin/ld.lld'
    composition.run([shutil.which('clang'), '--target=riscv32', '-march=rv32imac_zicsr', '-mabi=ilp32',
                     '-O2', '-g', '-Wall', '-Wextra', '-Werror', '-ffreestanding', '-fno-builtin',
                     '-fno-stack-protector', '-nostdlib', f'--ld-path={lld}', '-I', ROOT / 'firmware/npu',
                     *(['-DW1700K_TX8'] if tx8 else []),
                     *(['-DW1700K_TX8_R6'] if revision == 'r6' else []),
                     ROOT / 'firmware/npu/cold-ring-gate.c', f'-Wl,--just-symbols={base}', '-Wl,--no-relax',
                     '-Wl,-T,'+str(ROOT / 'tests/npu/cold-ring-gate.ld'), '-o', path])
    return path


def build_rx_publish(destination):
    path = destination / 'rx-publish.elf'
    source = ROOT / 'firmware/npu'
    lld = shutil.which('ld.lld') or ROOT / '.local/npu-barrier/lld/usr/lib/llvm-21/bin/ld.lld'
    composition.run([shutil.which('clang'), '--target=riscv32', '-march=rv32imac_zicsr', '-mabi=ilp32',
                     '-nostdlib', f'--ld-path={lld}', '-Wl,--no-relax,--build-id=none',
                     '-Wl,-T,' + str(source / 'rx-publish.ld'), source / 'rx-publish.S', '-o', path])
    return path


def build_cdm4(destination):
    path = destination / 'cdm4.elf'
    source = ROOT / 'firmware/npu/cdm4'
    lld = shutil.which('ld.lld') or ROOT / '.local/npu-barrier/lld/usr/lib/llvm-21/bin/ld.lld'
    composition.run([shutil.which('clang'), '--target=riscv32', '-march=rv32imac_zicsr', '-mabi=ilp32',
                     '-O2', '-g', '-Wall', '-Wextra', '-Werror', '-ffreestanding', '-fno-builtin',
                     '-fno-stack-protector', '-nostdlib', f'--ld-path={lld}', '-I', ROOT / 'firmware/tx8',
                     '-Wl,--no-relax,--build-id=none', '-Wl,-T,' + str(source / 'entry.ld'),
                     source / 'entry.S', source / 'submit.S', source / 'handoff.c', '-o', path])
    return path


def selected_cold_rings(lock):
    startup = lock.get('checked_npu_startup', 'native-ring-wait')
    image.require(startup in ('native-ring-wait', 'park-before-rings-v1'), 'unknown-checked-startup')
    return startup == 'park-before-rings-v1'


def selected_rx_publish(lock):
    mode = lock.get('checked_npu_rx_publish', 'native')
    image.require(mode in ('native', 'owner-fences-v1'), 'unknown-checked-rx-publish')
    return mode == 'owner-fences-v1'


def build(destination, *, firmware_directory=None, cold_ring_gate=None, rx_publish=None, tx8=False, revision=None):
    lock = json.loads((ROOT / 'firmware/source-lock.json').read_bytes())
    if lock.get('checked_npu_first_start') == 'tx8':
        selected = tx8_candidate.selected_revision(lock)
        image.require(revision in (None, selected), 'tx8-revision-mismatch')
        revision = selected
    tx8 = tx8 or revision is not None
    revision = revision or 'r5'
    if cold_ring_gate is None or rx_publish is None:
        if cold_ring_gate is None:
            cold_ring_gate = selected_cold_rings(lock)
        if rx_publish is None:
            rx_publish = selected_rx_publish(lock)
    image.require(not tx8 or (rx_publish and cold_ring_gate), 'tx8-requires-ordered-startup')
    image.require(not rx_publish or cold_ring_gate, 'rx-publish-requires-cold-rings')
    destination = destination.resolve()
    image.require(any(destination.is_relative_to(ROOT / name) for name in ('.local', '.build')), 'output-outside-build-storage')
    image.require(not destination.exists(), 'output-exists')
    firmware_directory = (firmware_directory or composition.CODE_INPUT.parent).resolve()
    code_input, data_input = [firmware_directory / name for name in
                             ('en7581_MT7996_npu_rv32.bin', 'en7581_MT7996_npu_data.bin')]
    image.require(firmware_directory.is_relative_to(ROOT), 'input-outside-workspace')
    original_code, original_data = code_input.read_bytes(), data_input.read_bytes()
    image.require((image.sha(original_code), image.sha(original_data)) == (image.CODE_SHA, image.DATA_SHA),
                  'wrong-original-pair')
    destination.mkdir(parents=True)
    selection = dict(rx_publish=rx_publish, tx8=tx8, cdm4=tx8 and revision == 'r6')
    inputs = source_inputs(**selection)
    paths, parts = composition.build(destination=destination / 'components', negative_controls=False,
                                     rro_wire=True, tx8=tx8)
    page_dir, rx_dir, packet_dir, tx_dir, descriptor_dir = [destination / name for name in ('page', 'rx', 'packet', 'tx', 'descriptor')]
    for path in (page_dir, rx_dir, packet_dir, tx_dir, descriptor_dir):
        path.mkdir()
    page_path = pages.build(page_dir, parts)
    rx_path = stats.build(rx_dir, parts, page_path)
    packet_path = packets.build(packet_dir, parts, rx_path)
    tx_path = tx.build(tx_dir, parts, page_path)
    descriptor_path = descriptor.build(descriptor_dir, parts, page_path, packet_path, tx_path)
    txbuf_dir = destination / 'tx-buffer'
    txbuf_dir.mkdir()
    txbuf_path = txbuf.build(txbuf_dir, parts, descriptor_path, tx8=tx8)
    rx_event_dir = destination / 'rx-event'
    rx_event_dir.mkdir()
    rx_event_path = rx_event.build(rx_event_dir, parts, txbuf_path)
    desc10_dir = destination / 'desc10'
    desc10_dir.mkdir()
    desc10_path = desc10.build(desc10_dir, parts, packet_path, rx_event_path, tx8=tx8)
    rx_pcie_dir = destination / 'rx-pcie'
    rx_pcie_dir.mkdir()
    rx_pcie_path = rx_pcie.build(rx_pcie_dir, parts, desc10_path, rx_event_path, packet_path, tx8=tx8)
    tail_dir = destination / 'pcie-tail'
    tail_dir.mkdir()
    tail_path = pcie_tail.build(tail_dir, parts, rx_pcie_path, desc10_path, rx_event_path, packet_path, tx_path, tx8=tx8)
    inode_dir = destination / 'inode'
    inode_dir.mkdir()
    inode_path = inode.build(inode_dir, parts, tail_path, rx_pcie_path, tx_path,
                            desc10_path, rx_event_path, packet_path, tx8=tx8)
    components = parts | {'cold-pages': page_path, 'rx-stats': rx_path, 'cold-packets': packet_path,
                          'cold-tx': tx_path, 'cold-descriptor': descriptor_path, 'cold-tx-buffer': txbuf_path,
                          'cold-rx-event': rx_event_path, 'cold-txdone': desc10_path,
                          'cold-rx-pcie': rx_pcie_path, 'cold-pcie-tail': tail_path, 'cold-inode': inode_path}
    if cold_ring_gate:
        components['cold-rings'] = build_cold_rings(destination, parts['rro-wire' if tx8 else 'base'], tx8=tx8, revision=revision)
    if rx_publish:
        components['rx-publish'] = build_rx_publish(destination)
    if tx8 and revision == 'r6':
        components['cdm4'] = build_cdm4(destination)
    layout = composition.memory_layout(components, original_code_bytes=len(original_code), negative_controls=False)
    hooks = hook_plan(original_code, components)
    edits = [dict(site=0x8401b230, before=struct.pack('<I', 58879).hex(),
                  after=struct.pack('<I', composition.layout.LAYOUT_HYPOTHESIS).hex(), purpose='checked bridge extent')]
    initializers = [dict(address=startup.STARTUP, bytes=struct.pack('<16I', startup.MAGIC, 1, 64, *([0] * 13)).hex(),
                         purpose='fresh startup descriptor')]
    if 'cdm4' in components:
        initializers.append(dict(address=image.CDM4_HEADER, bytes=image.CDM4_BYTES.hex(),
                                 purpose='CDM4 handoff capability, host gate initially closed'))
    slots = [dict(address=composition.native.PLAN, bytes=48, purpose='validated real loader memory/request plan'),
             dict(address=composition.boot.SESSION, bytes=20, purpose='fresh V2 session storage'),
             dict(address=composition.boot.LOADER, bytes=8, purpose='fresh per-boot identity')]
    code, data, manifest = image.assemble(original_code, original_data, components, hooks, edits, initializers, slots)
    image.require(source_inputs(**selection) == inputs, 'sources-changed-during-build')
    manifest['inputs'] = inputs | {str(code_input.relative_to(ROOT)): image.sha(original_code),
                                  str(data_input.relative_to(ROOT)): image.sha(original_data)}
    manifest['memory_layout'] = layout
    manifest['host_inputs'] = {str(path.relative_to(ROOT)): image.sha(path.read_bytes()) for path in paths[:2]}
    manifest['symbol_files'] = {name: str(path.relative_to(ROOT)) for name, path in components.items()}
    manifest['host_files'] = [str(path.relative_to(ROOT)) for path in paths[:2]]
    if tx8:
        spec = tx8_candidate.read_spec(ROOT, revision)
        if revision == 'r6':
            package_patch = (tx8_candidate.RELEASES, 'recipe_patch_sha256')
            ui_patch = (tx8_candidate.FLOWSENSE, 'flowsense_patch_sha256')
            for name, key in (*tx8_candidate.R6_PATCHES, package_patch, ui_patch):
                patch = 'firmware/tx8/' + name
                digest = image.sha((ROOT / patch).read_bytes())
                image.require(digest == spec[key], 'tx8-host-patch-pin-mismatch')
                manifest['inputs'][patch] = digest
        pins = dict(code=image.sha(code), data=image.sha(data))
        image.require(spec['checked_npu_pair'] == pins, 'tx8-pair-pin-mismatch')
        if lock.get('checked_npu_first_start') == 'tx8':
            image.require(lock['checked_npu_pair'] == pins, 'tx8-lock-mismatch')
    (destination / 'CODE.bin').write_bytes(code)
    (destination / 'DATA.bin').write_bytes(data)
    (destination / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return destination, manifest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cold-ring-gate', action='store_const', const=True, default=None,
                        help='explicitly request the coordinator handoff before selecting a new lock')
    parser.add_argument('--rx-publish', action=argparse.BooleanOptionalAction, default=None,
                        help='qualify an explicit RX ordering profile before selecting its source lock')
    parser.add_argument('--tx8', action='store_true', help='Build the PPE and first-start candidate')
    parser.add_argument('--revision', choices=tx8_candidate.REVISIONS, help='Select a TX8 revision')
    parser.add_argument('--firmware-directory', type=Path,
                        help='Pinned original MT7996 pair directory inside the workspace')
    args = parser.parse_args()
    path, manifest = build(args.output, firmware_directory=args.firmware_directory,
                           cold_ring_gate=args.cold_ring_gate, rx_publish=args.rx_publish, tx8=args.tx8, revision=args.revision)
    print(json.dumps(dict(output=str(path), code=manifest['code'], data=manifest['data'], hooks=len(manifest['hooks']),
                          loader_provisioned=False)))


if __name__ == '__main__':
    main()
