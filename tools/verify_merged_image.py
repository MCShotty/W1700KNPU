#!/usr/bin/env python3
"""Inspect the built FIT, packages and module ABI without executing firmware."""
import argparse
import gzip
import hashlib
import io
import json
import os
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
from build_firmware import locked_build_path, require_pair_pins

ROOT = Path(__file__).resolve().parents[1]
BUILD = locked_build_path(ROOT, json.loads((ROOT / 'firmware/source-lock.json').read_bytes()))
OUT = ROOT / '.local/merge-nonoc-20260923/image-verification'
CORE_OBJECT_NAMES = frozenset(name + '.o' for name in (
    'barrier', 'admission', 'control-v2', 'bootstrap', 'bootstrap-v2', 'cold-setup',
    'startup', 'allocator', 'cold-page', 'cold-packet', 'cold-indication', 'cold-tx',
    'cold-descriptor', 'cold-tx-buffer', 'cold-rx-event', 'cold-txdone', 'cold-rx-pcie',
    'cold-pcie-tail', 'cold-inode', 'rro-lifetime', 'rro-native', 'rro-wire', 'rro-session',
    'gdma', 'tunnel-header', 'tunnel-packet'))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args):
    done = subprocess.run(list(map(str, args)), capture_output=True, timeout=180)
    assert done.returncode == 0, done.stderr.decode(errors='replace')[-4000:]
    return done.stdout


def verify_core_archive(core, objects):
    archive = core / 'libw1700k-npu.a'
    members = run(['ar', 't', archive]).decode().splitlines()
    assert len(members) == len(set(members)), 'Duplicate RV32 archive members'
    assert set(members) == set(objects), 'RV32 archive member set differs from normal objects'
    actual = {name: hashlib.sha256(run(['ar', 'p', archive, name])).hexdigest()
              for name in members}
    assert actual == objects, 'RV32 archive contains stale or different object bytes'
    return actual


def verify_core_objects(core):
    objects = {}
    for path in core.glob('*.o'):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        assert elf['e_machine'] == 'EM_RISCV' and elf.elfclass == 32
        assert elf.get_section_by_name('.text')['sh_size'] > 0
        objects[path.name] = sha(path)
    assert objects.keys() == CORE_OBJECT_NAMES, (
        'RV32 normal object set differs', sorted(CORE_OBJECT_NAMES - objects.keys()),
        sorted(objects.keys() - CORE_OBJECT_NAMES))
    return objects


def prop(path, node, name, kind='s', optional=False):
    done = subprocess.run(['fdtget', '-t', kind, str(path), node, name], capture_output=True, text=True)
    assert done.returncode == 0 or optional, done.stderr
    return done.stdout.strip() if done.returncode == 0 else None


def select_fit_configuration(image, image_types):
    """Resolve the W1700K sysupgrade profile, not an arbitrary image by type."""
    def reference(node, propname):
        raw = bytes(int(x, 16) for x in prop(image, node, propname, 'bx').split())
        if not re.fullmatch(rb'[A-Za-z0-9_-]+\0', raw):
            raise ValueError(f'{node}/{propname}: expected exactly one FIT node name')
        return raw[:-1].decode('ascii')

    parent = '/configurations'
    default = reference(parent, 'default')
    if default not in run(['fdtget', '-l', image, parent]).decode().splitlines():
        raise ValueError(f'Unknown default FIT configuration: {default}')
    node = parent + '/' + default
    properties = set(run(['fdtget', '-p', image, node]).decode().splitlines())
    if properties - {'description', 'compatible'} != {'kernel', 'fdt', 'loadables'}:
        raise ValueError(f'Unsupported W1700K sysupgrade configuration: {sorted(properties)}')
    selected = {'name': default}
    for key, role, kind in [('kernel', 'kernel', 'kernel'), ('fdt', 'fdt', 'flat_dt'),
                            ('loadables', 'rootfs', 'filesystem')]:
        name = reference(node, key)
        if image_types.get(name) != kind:
            raise ValueError(f'{node}/{key}: {name} does not reference a {kind} image')
        selected[role] = name
    return selected


def extract_fit_components(image, directory):
    names = run(['fdtget', '-l', image, '/images']).decode().splitlines()
    if len(names) != len(set(names)) or any(not re.fullmatch(r'[a-zA-Z0-9_-]+', n) for n in names):
        raise ValueError('Invalid FIT subimage names')
    types = {n: prop(image, '/images/' + n, 'type') for n in names}
    selected = select_fit_configuration(image, types)
    components, paths = [], {}
    for index, name in enumerate(names):
        node, output = '/images/' + name, directory / (name + '.bin')
        if output.exists() or output.is_symlink():
            raise FileExistsError(output)
        run(['dumpimage', '-T', 'flat_dt', '-p', index, '-o', output, image])
        hashes = []
        for child in run(['fdtget', '-l', image, node]).decode().splitlines():
            algorithm = prop(image, node + '/' + child, 'algo', optional=True)
            if algorithm not in ('sha1', 'sha256', 'md5'):
                continue
            expected = bytes(int(b, 16) for b in prop(image, node + '/' + child, 'value', 'bx').split())
            assert hashlib.new(algorithm, output.read_bytes()).digest() == expected
            hashes.append(dict(algorithm=algorithm, value=expected.hex()))
        assert hashes, name
        components.append(dict(name=name, type=types[name], sha256=sha(output), verified_hashes=hashes))
        paths[name] = output
    return selected, components, {role: paths[selected[role]] for role in ('kernel', 'fdt', 'rootfs')}


MODULE_NAMES = ('mt76.ko', 'mt76-connac-lib.ko', 'mt7996e.ko', 'airoha_npu.ko')
# The locked W1700K OpenWrt strip-kmod.sh profile: NO_RENAME=1, no KEEP_BUILD_ID or KEEP_SYMBOLS.
KMOD_OBJCOPY_ARGS = ('-R', '.comment', '-R', '.pdr', '-R', '.mdebug.abi32', '-R', '.gnu.attributes',
                     '-R', '.reginfo', '-R', '.MIPS.abiflags', '-R', '.note.GNU-stack',
                     '-x', '-G', '__this_module', '--strip-unneeded', '-R', '.note.gnu.build-id')


def bound_producer(root, receipt, expected_sha256):
    from npu_world_sources import linked_module_sources
    path = root / receipt
    if (not re.fullmatch(r'[0-9a-f]{64}', expected_sha256) or path.is_symlink()
            or not path.resolve(strict=True).is_relative_to(root.resolve()) or sha(path) != expected_sha256):
        raise ValueError('Module producer path or digest mismatch')
    linked = linked_module_sources(root, path)
    if linked['receipt_sha256'] != expected_sha256:
        raise ValueError('Module producer changed during verification')
    return linked


def producer_input_root(workspace, selected, build_directory=Path('.build/merged-openwrt')):
    if selected is None:
        return workspace
    # Both mounts name the same snapshot root, but only the workspace has
    # writable build/log overlays. A producer may pin the image being replaced.
    if (selected == workspace.resolve() or selected != selected.resolve(strict=True) or not selected.is_dir()
            or not selected.samefile(workspace) or any(not os.statvfs(path).f_flag & os.ST_RDONLY
                for path in (selected, selected / build_directory, selected / '.local/merge-nonoc-20260923'))):
        raise ValueError('Producer view must be a read-only mount of the same source snapshot')
    for name in ('firmware/source-lock.json', 'firmware/build.config'):
        if sha(selected / name) != sha(workspace / name):
            raise ValueError(f'Producer view differs from the image workspace: {name}')
    return selected


def compare_packaged_modules(root, build, linked, packaged, scratch):
    from npu_world_sources import relative_file
    build = build.resolve(strict=True)
    config = build / '.config'
    config_hash = sha(root / 'firmware/build.config')
    text = config.read_text()
    lines = set(text.splitlines())
    versions = re.findall(r'^CONFIG_GCC_VERSION="([0-9]+(?:\.[0-9]+)+)"$', text, re.MULTILINE)
    required = {'CONFIG_KERNEL_KALLSYMS=y', 'CONFIG_TARGET_ARCH_PACKAGES="aarch64_cortex-a53"', 'CONFIG_TARGET_SUFFIX="musl"'}
    if (sha(config) != config_hash or len(versions) != 1 or not required <= lines
            or {'CONFIG_NO_STRIP=y', 'CONFIG_KERNEL_PROFILING=y'} & lines):
        raise ValueError('Unsupported or unlocked W1700K module packaging profile')
    staging = (build / 'staging_dir').resolve(strict=True)
    objcopy = (staging / f'toolchain-aarch64_cortex-a53_gcc-{versions[0]}_musl/bin/aarch64-openwrt-linux-musl-objcopy').resolve()
    if not staging.is_relative_to(build) or not objcopy.is_file() or not objcopy.is_relative_to(staging):
        raise ValueError('The configured OpenWrt AArch64 objcopy is required')
    tool_hash = sha(objcopy)
    artifacts = linked['artifacts']
    if (len(artifacts) != len(MODULE_NAMES) or {Path(k).name for k in artifacts} != set(MODULE_NAMES)
            or set(packaged) != set(MODULE_NAMES)):
        raise ValueError('Expected exactly the four selected kernel modules')
    modules = {}
    with tempfile.TemporaryDirectory(prefix='package-compare-', dir=scratch) as tmp:
        for relative, expected in sorted(artifacts.items()):
            source = relative_file(root, relative)
            if sha(source) != expected:
                raise ValueError(f'Producer artifact changed: {relative}')
            dest = Path(tmp) / source.name
            run([objcopy, *KMOD_OBJCOPY_ARGS, source, dest])
            normalized = sha(dest)
            modules[source.name] = dict(linked_sha256=expected, expected_packaged_sha256=normalized,
                                        actual_packaged_sha256=packaged[source.name],
                                        matches=normalized == packaged[source.name])
            if sha(source) != expected:
                raise ValueError(f'Producer artifact changed during comparison: {relative}')
    if sha(config) != config_hash or sha(objcopy) != tool_hash:
        raise ValueError('Packaging configuration or tool changed during comparison')
    mismatches = sorted(name for name, row in modules.items() if not row['matches'])
    return dict(matches=not mismatches, mismatches=mismatches, modules=modules,
                producer=linked['receipt'], producer_sha256=linked['receipt_sha256'],
                source_lock_sha256=linked['source_lock_sha256'], config_sha256=config_hash,
                profile='openwrt-w1700k-no-rename-no-build-id',
                objcopy=str(objcopy.relative_to(build)), objcopy_sha256=tool_hash,
                objcopy_args=list(KMOD_OBJCOPY_ARGS))


def board_identity(dtb):
    model, compatible = prop(dtb, '/', 'model'), prop(dtb, '/', 'compatible')
    assert model == 'Gemtek W1700K (OpenWrt U-Boot layout)'
    assert 'gemtek,w1700k-ubi' in compatible.split()
    return model, compatible


def compare_module_image(image, root, build, linked, scratch):
    """Check packaged bytes in an existing FIT without running a world build or boot."""
    image_hash = sha(image)
    kernel = json.loads((root / 'firmware/source-lock.json').read_bytes())['kernel']
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', kernel):
        raise ValueError('Unsupported target kernel version')
    with tempfile.TemporaryDirectory(prefix='fit-compare-', dir=scratch) as tmp:
        directory = Path(tmp)
        selected, components, paths = extract_fit_components(image, directory)
        model, compatible = board_identity(paths['fdt'])
        packaged = {name: hashlib.sha256(run(['unsquashfs', '-processors', '1', *_unsquashfs_extra_flags(), '-cat',
                    paths['rootfs'], f'lib/modules/{kernel}/{name}'])).hexdigest() for name in MODULE_NAMES}
        binding = compare_packaged_modules(root, build, linked, packaged, directory)
    if sha(image) != image_hash:
        raise ValueError('FIT changed during inspection')
    return dict(matches=binding['matches'], image_sha256=image_hash, fit_configuration=selected,
                components=components, model=model, compatible=compatible, packaged_module_provenance=binding,
                full_image_verified=False, module_loaded=False, hardware=False)


def save_comparison(directory, result):
    with (directory / 'module-comparison.json').open('x') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')


def image_versions(root, build, lock):
    kernel, mt76 = lock['kernel'], lock['mt76']
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', kernel) or not re.fullmatch(r'[0-9a-f]{40}', mt76):
        raise ValueError('Invalid kernel or mt76 pin')
    files = {item['path']: item['sha256'] for item in lock['openwrt']['changed_files']}
    recipe = 'package/kernel/mt76/Makefile'
    if sha(build / recipe) != files[recipe] or sha(root / 'firmware/overlay/openwrt/version') != files['version']:
        raise ValueError('Image version inputs differ from the source lock')
    makefile = (build / recipe).read_text()
    dates = re.findall(r'^PKG_SOURCE_DATE:=([0-9]{4}-[0-9]{2}-[0-9]{2})$', makefile, re.M)
    if len(dates) != 1 or re.findall(r'^PKG_SOURCE_VERSION:=(.+)$', makefile, re.M) != [mt76]:
        raise ValueError('Prepared mt76 recipe differs from its pin')
    revision = (root / 'firmware/overlay/openwrt/version').read_text().strip()
    if revision.endswith('-tx8-r6') or 'tx8_revision' in lock:
        import tx8_candidate
        spec = tx8_candidate.read_spec(root, 'r6')
        inputs = tx8_candidate.mainline_inputs(root, spec)
        base = json.loads(inputs[tx8_candidate.MAINLINE])
        if (lock.get('upstream_branch') != 'main' or lock['openwrt']['base'] != base['openwrt'] or
                lock.get('official_openwrt_integrated') != base['openwrt'] or
                lock.get('carrier_sources', {}).get('commit') != spec['carrier'] or
                lock.get('carrier_sources', {}).get('files') != base['carrier_files'] or
                lock['snapshot'] != spec['snapshot'] or kernel != spec['kernel'] or mt76 != spec['mt76'] or
                revision != spec['version'] or {k: v['commit'] for k, v in lock['feeds'].items()} != base['feeds']):
            raise ValueError('TX8 r6 mainline, board, kernel, feed or version mismatch')
        for name, tree, entries in [('openwrt', build, base['openwrt_files']),
                                    ('luci', build / 'feeds/luci', base['luci_files'])]:
            locked = {r['path']: r['sha256'] for r in lock[name]['changed_files']}
            for row in entries:
                path, digest = row['path'], row['sha256']
                if locked.get(path) != digest or sha(tree / path) != digest:
                    raise ValueError(f'TX8 r6 {name} input mismatch: {path}')
        for recipe_path, digest in (spec['recipes'] | spec['flowsense_files']).items():
            if files.get(recipe_path) != digest or sha(build / recipe_path) != digest:
                raise ValueError(f'TX8 r6 package recipe mismatch: {recipe_path}')
        for name, key in tx8_candidate.R6_PATCHES:
            patch = tx8_candidate.overlay_path(name)
            if files.get(patch) != spec[key] or sha(build / patch) != spec[key]:
                raise ValueError(f'TX8 r6 host patch mismatch: {name}')
        if (tx8_candidate.selected_revision(lock) != 'r6' or
                lock.get('checked_npu_first_start') != 'tx8' or
                lock.get('checked_npu_pair') != spec['checked_npu_pair'] or
                files[recipe] != spec['mt76_recipe_sha256']):
            raise ValueError('TX8 r6 radio, pair or version mismatch')
    # The merge label identifies the integrated upstream tree. The carrier
    # checkout is a different commit. Bind the TX iteration to the snapshot.
    carrier = lock['openwrt']['base']
    upstream = lock.get('official_openwrt_integrated', carrier)
    if not all(isinstance(pin, str) and re.fullmatch(r'[0-9a-f]{40}', pin)
               for pin in (carrier, upstream)):
        raise ValueError('Invalid pinned carrier or integrated revision')
    snapshot = lock.get('snapshot', '')
    prefix = 'main' if revision.endswith('-tx8-r6') else 'ubi2'
    tag = re.fullmatch(prefix + r'-[0-9]{8}-([0-9a-f]{8})-checked-npu-(tx[0-9]+(?:-r[1-9][0-9]*)?)', snapshot)
    suffix = ''
    if tag:
        if 'official_openwrt_integrated' not in lock or tag[1] != upstream[:8]:
            raise ValueError('Integrated source and snapshot differ')
        suffix = '-' + tag[2]
    elif '-checked-npu-tx' in snapshot:
        raise ValueError('Invalid checked NPU snapshot')
    if not re.fullmatch(r'r[0-9]+-merged-' + upstream[:10] + suffix, revision):
        raise ValueError('Revision does not identify the pinned carrier or integrated snapshot')
    if (build / 'version').exists() and sha(build / 'version') != files['version']:
        raise ValueError('Prepared version differs from the source lock')
    return kernel, revision, 'mt76-' + dates[0].replace('-', '.') + '~' + mt76[:8]


def module(path, kernel):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    assert elf['e_machine'] == 'EM_AARCH64'
    info = elf.get_section_by_name('.modinfo').data().split(b'\0')
    assert ('vermagic=' + kernel + ' SMP mod_unload aarch64').encode() in info
    table = elf.get_section_by_name('.symtab')
    defined = {s.name for s in table.iter_symbols() if s['st_shndx'] != 'SHN_UNDEF'}
    imports = {s.name for s in table.iter_symbols() if s['st_shndx'] == 'SHN_UNDEF'}
    return dict(path=str(path.relative_to(ROOT)), sha256=sha(path),
                info=[s.decode() for s in info if s.startswith((b'vermagic=', b'depends=', b'w1700k_tx8=', b'w1700k_wmm=',
                                                              b'w1700k_counters=', b'w1700k_ppe=', b'w1700k_mlo=', b'w1700k_roles=', b'w1700k_latency='))],
                npu_definitions=sorted(s for s in defined if 'npu' in s),
                npu_imports=sorted(s for s in imports if 'npu' in s)), defined, imports


def verify_r6_network(dtb):
    """Check wiring in the selected W1700K DTB without reading any device data."""
    eth = '/soc/ethernet@1fb50000'
    sw = '/soc/switch@1fb58000'
    npu = '/soc/npu@1e900000'
    pcie = '/soc/pcie@1fc00000'
    wlan = pcie + '/pcie@0,0/wifi@0,0'
    factory = ('/soc/spi@1fa10000/nand@0/partitions/partition@700000/volumes/'
               'ubi-volume-factory/nvmem-layout')
    lan, wan, eeprom = (factory + '/' + x for x in ('macaddr@6000', 'macaddr@5000', 'eeprom@0'))
    pools = ('/reserved-memory/qdma0-buf@87000000', '/reserved-memory/qdma1-buf@89000000')
    pcs = ('/soc/pcs@1fa08000', '/soc/pcs@1fa09000')
    phys = {n: f'{sw}/mdio/ethernet-phy@{n:x}' for n in (5, 8, 9, 10)}
    cpu = eth + '/ethernet@1'
    uplink = sw + '/ports/port@6'

    def read(keys):
        # Use bytes for both integer and string properties. A missing property
        # must be distinguishable from a present, zero-length boolean.
        args = [v for pair in keys for v in pair]
        rows = run(['fdtget', '-d', 'absent', '-t', 'bx', dtb, *args]).decode().splitlines()
        return [None if line == 'absent' else bytes(int(v, 16) for v in line.split())
                for line in rows]

    # Numeric phandles can change across compiler and source revisions.
    nodes = [eth, npu, cpu, lan, wan, eeprom, *pools, *pcs, *phys.values()]
    values = read([(node, 'phandle') for node in nodes])
    if (any(not v or len(v) != 4 or int.from_bytes(v, 'big') in (0, 0xffffffff) for v in values)
            or len(set(values)) != len(values)):
        raise ValueError('Missing or aliased W1700K network phandle')
    ref = dict(zip(nodes, values, strict=True))
    expected = {}

    def expect(node, propname, *parts):
        def encoded(v):
            if isinstance(v, int):
                return v.to_bytes(4, 'big')
            return v.encode('ascii') + b'\0' if isinstance(v, str) else v
        expected[node, propname] = b''.join(map(encoded, parts))

    expect(eth, 'compatible', 'airoha,en7581-eth')
    expect(sw, 'compatible', 'airoha,en7581-switch')
    expect(eth, 'airoha,npu', ref[npu])
    expect(eth, 'reg-names', 'fe', 'qdma0', 'qdma1')
    expect(eth, 'memory-region-names', 'qdma0-buf', 'qdma1-buf')
    expect(eth, 'memory-region', ref[pools[0]], ref[pools[1]])
    for pool, base, length in zip(pools, (0x87000000, 0x89000000), (32, 16), strict=True):
        expect(pool, 'reg', 0, base, 0, length << 20)
        expect(pool, 'no-map')

    expect(pcie, 'num-lanes', 2)
    expect('/soc/pcie@1fc20000', 'status', 'disabled')
    expect('/soc/pcie@1fc40000', 'status', 'okay')
    expect(pcie + '/pcie@0,0', 'device_type', 'pci')
    expect(pcie + '/pcie@0,0', 'ranges')
    expect(wlan, 'airoha,npu', ref[npu])
    expect(wlan, 'airoha,eth', ref[eth])
    expect(wlan, 'nvmem-cells', ref[eeprom])
    expect(wlan, 'nvmem-cell-names', 'eeprom')
    expect(eeprom, 'reg', 0, 0x1e00)
    expect(wan, 'reg', 0x5000, 6)
    expect(lan, 'reg', 0x6000, 6)
    expect(lan, '#nvmem-cell-cells', 1)
    for i in range(3):
        band = f'{wlan}/band@{i}'
        expect(band, 'reg', i)
        expect(band, 'nvmem-cells', ref[lan], i + 1)
        expect(band, 'nvmem-cell-names', 'mac-address')

    for node in (cpu, uplink):
        expect(node, 'phy-mode', 'internal')
        expect(node + '/fixed-link', 'speed', 10000)
        expect(node + '/fixed-link', 'full-duplex')
    expect(cpu, 'reg', 1)
    expect(cpu, 'nvmem-cells', ref[lan], 0)
    expect(uplink, 'reg', 6)
    expect(uplink, 'ethernet', ref[cpu])
    for mac, name, phy, link in ((2, 'wan', 8, pcs[0]), (4, 'lan2', 5, pcs[1])):
        node = f'{eth}/ethernet@{mac}'
        expect(node, 'reg', mac)
        expect(node, 'openwrt,netdev-name', name)
        expect(node, 'phy-mode', 'usxgmii')
        expect(node, 'managed', 'in-band-status')
        expect(node, 'phy-handle', ref[phys[phy]])
        expect(node, 'pcs-handle', ref[link])
        expect(node, 'nvmem-cell-names', 'mac-address')
        expect(node, 'nvmem-cells', ref[wan] if mac == 2 else ref[lan] + bytes(4))
    for n, phy in phys.items():
        expect(phy, 'reg', n)
        expect(phy, 'compatible', 'ethernet-phy-ieee802.3-c45' if n in (5, 8)
               else 'ethernet-phy-ieee802.3-c22')
    for port, name in ((1, 'lan3'), (2, 'lan4')):
        node = f'{sw}/ports/port@{port}'
        expect(node, 'reg', port)
        expect(node, 'label', name)
        expect(node, 'phy-mode', 'internal')
        expect(node, 'phy-handle', ref[phys[port + 8]])

    enabled = {eth, sw, npu, pcie, pcie + '/pcie@0,0', wlan, cpu, uplink, *pcs, *phys.values(),
               *pools, *(node for node, key in expected if key in ('label', 'nvmem-cell-names'))}
    for node in sorted(enabled):
        expected[node, 'status'] = (None, b'okay\0', b'ok\0')
    for (node, key), value in zip(expected, read(expected), strict=True):
        wanted = expected[node, key]
        if value not in (wanted if isinstance(wanted, tuple) else (wanted,)):
            raise ValueError(f'Unexpected W1700K network wiring: {node}/{key}')
    return dict(wan='wan', lan=['lan2', 'lan3', 'lan4'], switch_cpu_port=6,
                internal_fixed_mbps=10000, qdma_pool_mib=[32, 16], wifi_bands=[0, 1, 2],
                scope='Compiled device-tree wiring. Negotiated link speeds and RF are unmeasured.')



def verify_r6_base_files(revision, version, *, index=False):
    """OpenWrt's index uses a zero release. A built APK has the real commit count."""
    match = re.fullmatch(r'r[0-9]+-merged-([0-9a-f]{10})-tx8-r6', revision)
    release = '0' if index else r'[1-9][0-9]*(?:\.[0-9]{5})?'
    if not match or not re.fullmatch(release + '~' + match[1] + '-r6', version):
        raise ValueError('Unexpected r6 base-files package version')


def verify_r6_package_releases(build, packages, kernel, *, index=False):
    """Bind package identities to the r6 recipes checked by image_versions.

    The defconfig index uses full Git IDs and a literal kernel placeholder.
    The APK database uses eight hex digits and the complete kernel version.
    Never accept index syntax in an image or only compare the release suffix.
    """
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', kernel):
        raise ValueError('Invalid r6 kernel release')
    linux = '<LINUX_VERSION>' if index else kernel
    expected = {'airoha-en7581-mt7996-npu-firmware': '20261124_p7-r6'}
    # The kernel package index omits the value of LINUX_RELEASE. The
    # selected mainline include/kernel-version.mk sets it to 1 at build.
    for name in ('airoha-eth', 'airoha-npu', 'dsa-mt7530', 'dsa-mt7530-mmio',
                 'nf-flow', 'nft-bridge', 'nft-offload'):
        expected['kmod-' + name] = linux + ('-r' if index else '-r1')

    def field(recipe, text, key, pattern):
        values = re.findall(r'^' + key + r':=(.*)$', text, re.M)
        if len(values) != 1 or not re.fullmatch(pattern, values[0]):
            raise ValueError(f'Ambiguous r6 {key} in {recipe}')
        return values[0]

    for recipe, names in (
        ('kernel/mt76', ('kmod-mt76-core', 'kmod-mt76-connac', 'kmod-mt7996e',
                         'kmod-mt7996-firmware', 'kmod-mt7996-firmware-common')),
        ('kernel/mac80211', ('kmod-cfg80211', 'kmod-mac80211')),
        ('network/config/wifi-scripts', ('wifi-scripts',)),
        ('network/config/firewall4', ('firewall4',)),
        ('network/services/hostapd', ('wpad-openssl', 'hostapd-common')),
        ('utils/ucode', ('ucode', 'ucode-mod-nl80211')),
        ('luci-app-airoha-flowsense', ('luci-app-airoha-flowsense',)),
    ):
        text = (build / 'package' / recipe / 'Makefile').read_text()
        release = field(recipe, text, 'PKG_RELEASE', r'[0-9]+')
        if recipe in ('network/config/wifi-scripts', 'luci-app-airoha-flowsense'):
            version = field(recipe, text, 'PKG_VERSION', r'[0-9]+(?:\.[0-9]+)+')
        elif recipe == 'kernel/mac80211':
            version = field(recipe, text, 'PKG_SOURCE_VERSION', r'[0-9]+\.[0-9]+')
        else:
            date = field(recipe, text, 'PKG_SOURCE_DATE', r'[0-9]{4}-[0-9]{2}-[0-9]{2}')
            commit = field(recipe, text, 'PKG_SOURCE_VERSION', r'[0-9a-f]{40}')
            version = date.replace('-', '.') + '~' + (commit if index else commit[:8])
        if recipe.startswith('kernel/'):
            version = linux + '.' + version
        expected.update(dict.fromkeys(names, version + '-r' + release))

    for name, version in expected.items():
        if packages.get(name) != version:
            raise ValueError(f'Unexpected r6 package release for {name}, expected {version}')


R6_WIFI_SCRIPTS = {
    'lib/netifd/wireless/mac80211.sh': 'files-ucode',
    'usr/share/hostap/wdev.uc': 'files',
    'usr/share/ucode/wifi/hostapd.uc': 'files-ucode',
}


def verify_r6_wifi_scripts(root, build):
    """Check the installed fallback, interface setup and AP channel generator as a set."""
    for name, folder in R6_WIFI_SCRIPTS.items():
        source = build / 'package/network/config/wifi-scripts' / folder / name
        path = root / name
        if (not path.is_file() or path.resolve() != root.resolve() / name or
                sha(path) != sha(source)):
            raise ValueError(f'Wrong r6 Wi-Fi script in payload: {name}')


def verify_r6_defaults(root):
    # The candidate initializes a new config. A sysupgrade may keep a different one.
    options = ('flow_offloading', 'flow_offloading_hw', 'flow_offloading_bridge')
    sections = []
    current = None
    for raw in (root / 'etc/config/firewall').read_text().splitlines():
        line = raw.split('#', 1)[0].split()
        if line[:1] == ['config']:
            current = None
            if line[1:2] == ['defaults']:
                current = {}
                sections.append(current)
        elif current is not None and line[:1] == ['option'] and len(line) >= 2:
            if line[1] in options:
                if line[1] in current or len(line) != 3:
                    raise ValueError('Ambiguous firewall offload default')
                current[line[1]] = line[2]
    if sections != [dict.fromkeys(options, '1')]:
        raise ValueError('Missing r6 hardware flow offload defaults')
    if b'w1700k-nstr-v3' not in (root / 'usr/sbin/wpad').read_bytes():
        raise ValueError('Missing r6 wpad NSTR support')


def verify_radio_revision(name, info, revision):
    if name == 'airoha-eth.ko':
        tags = [v for v in info if v.startswith('w1700k_ppe=')]
        if tags != (['w1700k_ppe=qdma-v10'] if revision.endswith('-tx8-r6') else []):
            raise ValueError('Ethernet driver does not match the selected PPE revision')
        return
    if name in ('mt76.ko', 'mt76-connac-lib.ko', 'mt7996e.ko', 'cfg80211.ko', 'mac80211.ko'):
        mlo = [v for v in info if v.startswith('w1700k_mlo=')]
        if mlo != (['w1700k_mlo=v3'] if revision.endswith('-tx8-r6') else []):
            raise ValueError(f'{name} does not match the selected TX8 radio revision (MLO)')
    if name not in ('mt76.ko', 'mt76-connac-lib.ko', 'mt7996e.ko'):
        return
    tags = [v for v in info if v.startswith('w1700k_tx8=')]
    wmm = [v for v in info if v.startswith('w1700k_wmm=')]
    counters = [v for v in info if v.startswith('w1700k_counters=')]
    r6 = revision.endswith('-tx8-r6')
    roles = [v for v in info if v.startswith('w1700k_roles=')]
    latency = [v for v in info if v.startswith('w1700k_latency=')]
    if (tags != (['w1700k_tx8=r6'] if r6 else []) or
            latency != (['w1700k_latency=v5'] if r6 and name in ('mt76.ko', 'mt7996e.ko') else []) or
            roles != (['w1700k_roles=v2'] if r6 and name == 'mt7996e.ko' else []) or
            counters != (['w1700k_counters=v1'] if r6 and name == 'mt7996e.ko' else []) or
            wmm != (['w1700k_wmm=guard-v1'] if r6 and name == 'mt7996e.ko' else [])):
        raise ValueError(f'{name} does not match the selected TX8 radio revision')


def verify_control_ownership(name, defined, imports):
    control = {'npu_linux_control_init', 'npu_linux_control_exchange',
               'npu_linux_control_close', 'npu_linux_control_snapshot',
               'npu_client_v2_request', 'npu_client_v2_complete',
               'npu_linux_control_cold_exchange', 'npu_cold_client_request', 'npu_cold_client_complete'}
    if name == 'mt76.ko':
        assert not control & defined, 'Control state belongs to the provider, not each consumer'
        assert 'airoha_npu_wlan_control' not in imports
    if name == 'airoha_npu.ko':
        assert control | {'airoha_npu_wlan_control'} <= defined
        assert not control & imports, 'The provider must link its own control implementation'


ROOTFS_BOOT_MODES = {
    '':'drwxr-xr-x', 'bin':'drwxr-xr-x', 'etc':'drwxr-xr-x',
    'sbin':'drwxr-xr-x', 'usr':'drwxr-xr-x', 'usr/libexec':'drwxr-xr-x',
    'bin/busybox':'-rwxr-xr-x', 'sbin/init':'-rwxr-xr-x',
    'etc/passwd':'-rw-r--r--', 'etc/group':'-rw-r--r--', 'etc/shadow':'-rw-------',
    'usr/libexec/w1700k-release-helper':'-rwxr-xr-x',
}


def rootfs_owner_table(listing):
    rows = {}
    for line in listing.splitlines():
        match = re.fullmatch(r'([d-][rwxstST-]{9})\s+(\d+)/(\d+)\s+\d+\s+'
            r'\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}\s+squashfs-root(?:/(\S+))?', line)
        assert match, ('invalid-numeric-rootfs-listing', line)
        mode,uid,gid,name = match[1],int(match[2]),int(match[3]),match[4] or ''
        assert name in ROOTFS_BOOT_MODES and name not in rows, ('unexpected-rootfs-ownership-entry',name)
        assert mode == ROOTFS_BOOT_MODES[name] and (uid,gid) == (0,0), ('rootfs-boot-owner-or-mode',name,mode,uid,gid)
        rows[name] = dict(mode=mode,uid=uid,gid=gid)
    assert rows.keys() == ROOTFS_BOOT_MODES.keys(), ('missing-rootfs-ownership-entry',sorted(ROOTFS_BOOT_MODES.keys() - rows.keys()))
    return rows


def verify_rootfs_ownership(rootfs):
    leaves = [name for name,mode in ROOTFS_BOOT_MODES.items() if mode.startswith('-')]
    listing = run(['unsquashfs','-lln','-UTC',rootfs,*leaves]).decode('utf-8')
    return rootfs_owner_table(listing)


def expects_coherent_pool(lock):
    minor = lock['kernel'].rsplit('.', 1)[0]
    binding = f'target/linux/airoha/patches-{minor}/9999-w1700k-npu-coherent-pool-binding.patch'
    return any(row['path'] == binding for row in lock.get('openwrt', {}).get('changed_files', []))


def board_configuration(dtb, *, coherent_pool=False):
    regions = {'npu-binary@84000000': (0x84000000, 0xa00000),
               'npu-pkt@8a000000': (0x8a000000, 0x2c00000),
               'npu-txpkt@8cc00000': (0x8cc00000, 0x4000000),
               'npu-txbufid@90c00000': (0x90c00000, 0xe000),
               'npu-ba@90c0e000': (0x90c0e000, 0x200000)}
    handles = []
    for name, (address, size) in regions.items():
        node = '/reserved-memory/' + name
        cells = [int(n, 16) for n in prop(dtb, node, 'reg', 'x').split()]
        assert cells == [0, address, 0, size], (name, cells)
        assert prop(dtb, node, 'no-map', 'x') == ''
        handles.append(int(prop(dtb, node, 'phandle', 'x'), 16))
    npu = '/soc/npu@1e900000'
    assert prop(dtb, npu, 'status') == 'okay'
    names = ['binary', 'pkt', 'tx-pkt', 'tx-bufid', 'ba'] + (['dma'] if coherent_pool else [])
    assert prop(dtb, npu, 'memory-region-names').split() == names, 'NPU memory names differ from the selected lock'
    refs = [int(n, 16) for n in prop(dtb, npu, 'memory-region', 'x').split()]
    assert len(refs) == len(names) and refs[:len(handles)] == handles, 'NPU reservation handles differ'
    frequencies = []
    for name in run(['fdtget', '-l', dtb, '/opp-table']).decode().splitlines():
        raw = bytes(int(n, 16) for n in prop(dtb, '/opp-table/' + name, 'opp-hz', 'bx').split())
        assert len(raw) == 8
        frequencies.append(int.from_bytes(raw, 'big'))
    assert sorted(frequencies) == list(range(500000000, 1200000001, 50000000))
    result = dict(npu_regions=regions, cpu_opp_hz=sorted(frequencies),
                  scope='Device-tree configuration only; not measured CPU clocks or physical memory ownership.')
    if coherent_pool:
        from verify_npu_coherent_window import verify_dtb
        result['coherent_dma_pool'] = verify_dtb(dtb)
    return result


def main():
    global OUT
    parser = argparse.ArgumentParser()
    parser.add_argument('--name', default='image-verification')
    parser.add_argument('--module-receipt', type=Path, help='Source-bound four-module producer')
    parser.add_argument('--expected-producer-sha256', help='Independently pinned SHA256 of --module-receipt')
    parser.add_argument('--frozen-producer-root', type=Path,
                        help='Read producer inputs through a read-only snapshot view outside the build overlays')
    parser.add_argument('--modules-only-image', type=Path, metavar='FIT',
                        help='Compare the named FIT to the producer without requiring a complete world build')
    args = parser.parse_args()
    if not __debug__:
        parser.error('Image verification requires Python assertions enabled (no -O or PYTHONOPTIMIZE)')
    if (args.module_receipt is None) != (args.expected_producer_sha256 is None):
        parser.error('Use --module-receipt and --expected-producer-sha256 together')
    if args.modules_only_image is not None and args.module_receipt is None:
        parser.error('--modules-only-image requires a pinned module producer')
    if args.frozen_producer_root and (not args.module_receipt or args.module_receipt.is_absolute()):
        parser.error('--frozen-producer-root requires a snapshot-relative pinned module receipt')
    producer_root = producer_input_root(ROOT, args.frozen_producer_root, BUILD.relative_to(ROOT))
    linked = bound_producer(producer_root, args.module_receipt, args.expected_producer_sha256) if args.module_receipt else None
    assert re.fullmatch(r'[a-z0-9][a-z0-9-]*', args.name), 'Invalid receipt name'
    OUT = OUT.parent / args.name
    assert not OUT.exists(), 'Keep prior verification; use a fresh result directory for a changed image.'
    OUT.mkdir(parents=True)
    if args.modules_only_image is not None:
        result = compare_module_image(args.modules_only_image, producer_root, BUILD, linked, OUT)
        save_comparison(OUT, result)
        print(json.dumps(dict(matches=result['matches'], mismatches=result['packaged_module_provenance']['mismatches'],
                              receipt=str(OUT / 'module-comparison.json'))))
        return 0 if result['matches'] else 1
    image = BUILD / 'bin/targets/airoha/an7581/openwrt-airoha-an7581-gemtek_w1700k-ubi-squashfs-sysupgrade.itb'
    assert image.is_file()
    image_hash = sha(image)
    (OUT / 'fit.txt').write_bytes(run(['dumpimage', '-l', image]))
    selected, components, paths = extract_fit_components(image, OUT)
    dtb, rootfs, kernel = paths['fdt'], paths['rootfs'], paths['kernel']
    rootfs_owners = verify_rootfs_ownership(rootfs)
    model, compatible = board_identity(dtb)
    lock = json.loads((ROOT / 'firmware/source-lock.json').read_bytes())
    release, revision, mt76_directory = image_versions(ROOT, BUILD, lock)
    board = board_configuration(dtb, coherent_pool=expects_coherent_pool(lock))
    if revision.endswith('-tx8-r6'):
        board['network'] = verify_r6_network(dtb)
    (OUT / 'board.dts').write_bytes(run(['dtc', '-I', 'dtb', '-O', 'dts', dtb]))
    platform = BUILD / 'build_dir/target-aarch64_cortex-a53_musl/linux-airoha_an7581'
    built_kernel = platform / ('linux-' + release) / 'arch/arm64/boot/Image'
    assert gzip.decompress(kernel.read_bytes()) == built_kernel.read_bytes()
    root = OUT / 'rootfs'
    wifi_scripts = list(R6_WIFI_SCRIPTS) if revision.endswith('-tx8-r6') else []
    result = subprocess.run(['unsquashfs', '-no-xattrs', '-no-progress', '-d', str(root), str(rootfs),
                             'etc', 'lib/modules', 'lib/firmware', 'lib/apk', 'usr/libexec',
                             'usr/sbin', 'www/cgi-bin', *wifi_scripts], capture_output=True, text=True, timeout=180)
    (OUT / 'extract.log').write_text(result.stdout + result.stderr)
    assert result.returncode == 0, result.stderr
    packages = {}
    for block in (root / 'lib/apk/db/installed').read_text().split('\n\n'):
        fields = dict(line.split(':', 1) for line in block.splitlines() if line.startswith(('P:', 'V:')))
        if 'P' in fields:
            assert fields['P'] not in packages
            packages[fields['P']] = fields['V']
    required = ('kmod-airoha-npu', 'kmod-mt7996e', 'wpad-openssl', 'luci-ssl-openssl',
                'sqm-scripts', 'kmod-sched-cake', 'adblock', 'softethervpn5-server',
                'w1700k-npu-status', 'luci-app-w1700k-npu', 'luci-app-sqm',
                'luci-app-w1700k-softether-server', 'luci-app-airoha-flowsense',
                'luci-app-airoha-npu', 'luci-app-w1700k-fancontrol', 'luci-app-mlo', 'luci-app-wifi7')
    if revision.endswith('-tx8-r6'):
        required += ('kmod-airoha-eth', 'kmod-dsa-mt7530', 'kmod-dsa-mt7530-mmio',
                     'kmod-nf-flow', 'kmod-nft-offload', 'kmod-nft-bridge', 'firewall4', 'wifi-scripts')
        verify_r6_base_files(revision, packages.get('base-files', ''))
        verify_r6_package_releases(BUILD, packages, release)
    assert set(required) <= packages.keys(), sorted(set(required) - packages.keys())
    assert re.split(r'[~-]', packages['kernel'], maxsplit=1)[0] == release
    modules = {}
    for name in MODULE_NAMES:
        path = root / 'lib/modules' / release / name
        row, defined, imports = module(path, release)
        modules[name] = row
        verify_radio_revision(name, row["info"], revision)
        verify_control_ownership(name, defined, imports)
        if name == 'mt7996e.ko':
            assert 'mt76_npu_init' in imports
    if revision.endswith('-tx8-r6'):
        verify_r6_defaults(root)
        verify_r6_wifi_scripts(root, BUILD)
        # Reject a mixed upgrade containing old switch modules or the
        # unmodified flowtable implementation without peer cleanup.
        modules_dir = root / 'lib/modules' / release
        for name in ('mt7530.ko', 'mt7530-mmio.ko', 'nft_meta_bridge.ko', 'nf_conntrack_bridge.ko',
                     'nf_flow_table_inet.ko'):
            if not (modules_dir / name).is_file():
                raise ValueError(f'Missing r6 network module: {name}')
        _, definitions, _ = module(modules_dir / 'nf_flow_table.ko', release)
        if 'nf_flow_table_cleanup_peer' not in definitions:
            raise ValueError('Missing r6 per-peer flow teardown')
        for name in ('cfg80211.ko', 'mac80211.ko'):
            wireless, _, _ = module(root / 'lib/modules' / release / name, release)
            verify_radio_revision(name, wireless['info'], revision)
        eth, _, _ = module(root / 'lib/modules' / release / 'airoha-eth.ko', release)
        verify_radio_revision('airoha-eth.ko', eth['info'], revision)
    binding = None
    if linked is not None:
        binding = compare_packaged_modules(producer_root, BUILD, linked, {n: m['sha256'] for n, m in modules.items()}, OUT)
        if not binding['matches']:
            save_comparison(OUT, dict(matches=False, image_sha256=image_hash, fit_configuration=selected,
                                      packaged_module_provenance=binding, full_image_verified=False, hardware=False))
            raise ValueError(f"Packaged modules differ from the qualified producer: {binding['mismatches']}")
    module_paths = list((root / 'lib/modules').glob('*/*.ko'))
    assert all(p.parent.name == release for p in module_paths)
    for path in module_paths:
        module(path, release)
    helper = root / 'usr/libexec/w1700k-release-helper'
    assert sha(helper) == sha(BUILD / 'files/usr/libexec/w1700k-release-helper')
    assert helper.stat().st_mode & 0o111 and not helper.stat().st_mode & 0o022
    fw = root / 'lib/firmware/airoha'
    pair_manifest = json.loads((fw / 'w1700k-npu-pair.json').read_bytes())
    code, data = ((fw / name).read_bytes() for name in
                  ('en7581_MT7996_npu_rv32.bin', 'en7581_MT7996_npu_data.bin'))
    npu_image.validate(code, data, pair_manifest)
    require_pair_pins(lock.get('checked_npu_pair'), code, data)
    staged = BUILD / 'bin/npu-checked'
    for name in ('en7581_MT7996_npu_rv32.bin', 'en7581_MT7996_npu_data.bin', 'w1700k-npu-pair.json'):
        assert sha(fw / name) == sha(staged / name)
    for name, digest in pair_manifest['inputs'].items():
        source = (ROOT / name).resolve()
        assert source.is_relative_to(ROOT) and sha(source) == digest, ('changed-pair-input', name)
    wifi_sources = platform / mt76_directory / 'firmware/mt7996'
    wifi_firmware = {}
    for path in (root / 'lib/firmware/mediatek/mt7996').glob('*.bin'):
        assert sha(path) == sha(wifi_sources / path.name)
        wifi_firmware[path.name] = sha(path)
    assert {'mt7996_wm.bin', 'mt7996_wa.bin', 'mt7996_dsp.bin', 'mt7996_rom_patch.bin'} <= wifi_firmware.keys()
    core = BUILD / 'bin/npu'
    core_objects = verify_core_objects(core)
    archive = core / 'libw1700k-npu.a'
    archive_members = verify_core_archive(core, core_objects)
    metadata = OUT / 'fwtool.json'
    run([BUILD / 'staging_dir/host/bin/fwtool', '-i', metadata, image])
    data = json.loads(metadata.read_text())
    assert str(data['compat_version']) == '2.0'
    assert 'gemtek,w1700k-ubi' in data['new_supported_devices']
    assert data['version']['revision'] == revision
    assert (root / 'etc/openwrt_version').read_text().strip() == revision
    assert sha(image) == image_hash
    receipt = dict(passed=True, image=str(image.relative_to(ROOT)), sha256=image_hash,
                   bytes=image.stat().st_size, components=components, model=model,
                   compatible=compatible, metadata=data, packages=packages, fit_configuration=selected,
                   packaged_module_provenance=binding, pinned_module_bytes_verified=binding is not None,
                   rootfs_numeric_boot_ownership=rootfs_owners,
                   board_configuration=board,
                   wifi_firmware_sha256=wifi_firmware,
                   rv32_core=dict(objects=core_objects, archive_sha256=sha(archive),
                                  archive_members=archive_members,
                                  bootable_replacement=False),
                   checked_npu_pair=dict(code=pair_manifest['code'], data=pair_manifest['data'],
                                         manifest_sha256=sha(fw / 'w1700k-npu-pair.json'),
                                         hooks=len(pair_manifest['hooks']), loader_provisioned=False,
                                         physical_acceptance=False),
                   selected_modules=modules, all_module_abi_checks=len(module_paths),
                   source_lock_sha256=sha(ROOT / 'firmware/source-lock.json'),
                   limits=['Offline image integrity/package/ABI checks only, not boot, throughput or physical recovery.',
                           'The FIT-declared default is inspected, not a bootloader override or signature trust decision.',
                           'Without a pinned producer, module ABI checks do not identify the qualified module bytes.',
                           'Linux V2 client and once-owned initial setup are compiled into the provider; full strict setup and physical cold-lifetime proof remain incomplete.',
                           'The checked experimental raw CODE/DATA pair is packaged; physical cold containment,strict full setup and retirement remain incomplete.'])
    path = OUT / 'result.json'
    path.write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps(dict(passed=True, image_sha256=image_hash, bytes=receipt['bytes'],
                         packages=len(packages), module_abi_checks=len(module_paths),
                         pinned_module_bytes_verified=receipt['pinned_module_bytes_verified'], receipt=str(path))))


if __name__ == '__main__':
    raise SystemExit(main())
