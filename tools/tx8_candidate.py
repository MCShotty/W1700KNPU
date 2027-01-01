#!/usr/bin/env python3
"""Export an isolated TX8 development tree with its own package and lock."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
RECIPE = 'package/firmware/linux-firmware/airoha.mk'
PROVIDER = '9999-w1700k-zzz-live-rro.patch'


MT76 = 'package/kernel/mt76/Makefile'
REVISIONS = ('r5', 'r6')
RADIO = '911-w1700k-tx8-r6-triband.patch'
WMM = '912-w1700k-tx8-r6-wmm.patch'
COUNTERS = '913-w1700k-tx8-r6-counters.patch'
MLO = '914-w1700k-tx8-r6-mlo.patch'
LIFETIME = '915-w1700k-mt76-link-lifetime.patch'
AIR_LINK = '916-w1700k-tx8-air-link.patch'
ROLES = '917-w1700k-mld-station-roles.patch'
LATENCY = '918-w1700k-mlo-latency.patch'
MLO_BIND = '919-w1700k-mlo-ppe.patch'
TXQ_PHY = '920-w1700k-reuse-validated-phy.patch'
PPE_BIND = '9999-w1700k-zzzzzz-mlo-bind.patch'
BACKPORTS = '611-w1700k-nstr-link-station.patch'
PRIORITY = '612-w1700k-ppe-priority.patch'
HOSTAPD = '9999-w1700k-mld-nstr.patch'
BRIDGE = '001-w1700k-bridge-flowtable.patch'
DECODER = '113-w1700k-report-decoder-allocation-failure.patch'
FIREWALL = '002-w1700k-default-flow-offload.patch'
RELEASES = 'r6-package-releases.patch'
FLOWSENSE = 'r6-flowsense.patch'
MAINLINE = 'r6-mainline.json'
OPENWRT = 'r6-mainline.patch'
LUCI = 'r6-luci.patch'
CONFIG = 'r6-build-config.patch'
R6_INPUTS = ((CONFIG, 'config_patch_sha256'), (MAINLINE, 'mainline_sha256'), (OPENWRT, 'mainline_patch_sha256'),
             (LUCI, 'luci_patch_sha256'), (RELEASES, 'recipe_patch_sha256'),
             (FLOWSENSE, 'flowsense_patch_sha256'))
CDM4 = '9999-w1700k-zzzzz-cdm4-accounting.patch'
CDM4_ABI = 'airoha_tx8_cdm4.h'
PPE = '9999-w1700k-zzzz-qdma-accounting.patch'
RADIO_PATCHES = ((RADIO, 'radio_patch_sha256'), (WMM, 'wmm_patch_sha256'),
                 (COUNTERS, 'counter_patch_sha256'), (MLO, 'mlo_patch_sha256'),
                 (LIFETIME, 'lifetime_patch_sha256'), (AIR_LINK, 'air_patch_sha256'),
                 (ROLES, 'roles_patch_sha256'), (LATENCY, 'latency_patch_sha256'),
                 (MLO_BIND, 'mlo_bind_patch_sha256'), (TXQ_PHY, 'phy_patch_sha256'))
R6_PATCHES = RADIO_PATCHES + ((PPE, 'ppe_patch_sha256'), (FIREWALL, 'fw4_patch_sha256'),
                             (BRIDGE, 'bridge_patch_sha256'), (DECODER, 'decoder_patch_sha256'),
                             (BACKPORTS, 'backports_patch_sha256'), (HOSTAPD, 'hostapd_patch_sha256'),
                             (PRIORITY, 'priority_patch_sha256'), (PPE_BIND, 'ppe_bind_patch_sha256'),
                             (CDM4, 'cdm4_patch_sha256'), (CDM4_ABI, 'cdm4_abi_sha256'))


def overlay_path(name):
    if name == DECODER:
        return 'package/utils/ucode/patches/' + name
    if name in (BRIDGE, FIREWALL):
        return 'package/network/config/firewall4/patches/' + name
    if name in (BACKPORTS, PRIORITY):
        return 'package/kernel/mac80211/patches/subsys/' + name
    if name == HOSTAPD:
        return 'package/network/services/hostapd/patches/' + name
    if name == CDM4_ABI:
        return 'target/linux/airoha/files-6.18/drivers/net/ethernet/airoha/' + name
    if name in (PPE, CDM4, PPE_BIND):
        return 'target/linux/airoha/patches-6.18/' + name
    return 'package/kernel/mt76/patches/' + name


def read_spec(root, revision):
    if revision not in REVISIONS:
        raise ValueError('Unknown TX8 revision')
    name = 'tx8.json' if revision == 'r5' else 'tx8-r6.json'
    spec = json.loads((root / 'firmware' / name).read_bytes())
    if not all(spec[k].endswith('-tx8-' + revision) for k in ('version', 'snapshot', 'build_directory')):
        raise ValueError('Inconsistent TX8 revision')
    return spec


def selected_revision(lock):
    rev = lock.get('tx8_revision', 'r5')
    if rev not in REVISIONS or (lock.get('checked_npu_first_start') == 'tx8' and
                                not lock['snapshot'].endswith('-tx8-' + rev)):
        raise ValueError('TX8 revision differs from lock')
    return rev


def candidate(root, revision='r5'):
    lock = (root / 'firmware/source-lock.json').read_bytes()
    spec = read_spec(root, revision)
    if (spec['parent'] != sha256(lock).hexdigest() or
            spec['production_selected'] is not False or spec['physical'] is not False):
        raise ValueError('Expected the pinned TX7 parent and an offline TX8 candidate')
    return spec


def substitute(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise ValueError(f'Unexpected parent input in {path}')
    path.write_text(text.replace(old, new))


def mainline_inputs(root, spec):
    files = {}
    for name, key in R6_INPUTS:
        data = (root / 'firmware/tx8' / name).read_bytes()
        if sha256(data).hexdigest() != spec[key]:
            label = {RELEASES: 'package release', FLOWSENSE: 'FlowSense'}.get(name, name)
            raise ValueError(f'TX8 {label} input differs from the candidate lock')
        files[name] = data
    return files


def select_mainline(root, lock, spec):
    """Use an official main checkout. Import only named board files from the previous carrier."""
    files = mainline_inputs(root, spec)
    source = json.loads(files[MAINLINE])
    directory = root / 'firmware'
    overlay = directory / 'overlay/openwrt'
    parent = lock['openwrt']
    upstream = source['openwrt']
    if (spec['carrier'] != parent['base'] or upstream[:10] not in spec['version'] or
            set(source['feeds']) != set(lock['feeds'])):
        raise ValueError('Inconsistent r6 mainline pins')

    # 911-920 contain the complete port onto the new mt76. Applying the
    # old 900 series first would mix two driver ABIs. ucode now needs a VM
    # argument for set_error(), so replace the old decoder patch as well.
    previous = {r['path']: r for r in parent['changed_files']}
    present = {p.relative_to(overlay).as_posix() for p in overlay.rglob('*') if p.is_file()}
    retained = set(source['retain_overlay'])
    replaced = set(source['replace_overlay'])
    if present != retained | replaced or retained & replaced:
        raise ValueError('Unexpected TX7 overlay inventory')
    for path in present:
        item = overlay / path
        if item.is_symlink() or sha256(item.read_bytes()).hexdigest() != previous[path]['sha256']:
            raise ValueError(f'Changed TX7 overlay: {path}')
    for path in replaced:
        (overlay / path).unlink()

    for name, pin in source['feeds'].items():
        lock['feeds'][name]['commit'] = pin
    luci = source['feeds']['luci']
    lock['luci'].update(base=luci, local_head=luci, changed_files=source['luci_files'])
    # Keep the expected output hash when the UI or a kernel patch changes
    # one of the imported files. The importer also verifies its input blob.
    rows = {r['path']: r for r in source['carrier_files']}
    rows.update({row['path']: row for row in source['openwrt_files']})
    for path, digest in (spec['recipes'] | spec['flowsense_files']).items():
        rows[path] = dict(path=path, mode=rows.get(path, {}).get('mode', '0o644'), sha256=digest)
    for path in sorted(retained | {c['destination'] for c in lock['component_sources']
                                    if c['tree'] == 'openwrt'}):
        if path in rows:
            raise ValueError(f'Duplicate mainline input: {path}')
        rows[path] = previous[path]
    lock.update(tx8_revision='r6', kernel=spec['kernel'], mt76=spec['mt76'],
                upstream_branch='main', upstream_release=None,
                official_openwrt_base=upstream, official_openwrt_integrated=upstream,
                carrier_sources=dict(url=parent['url'], commit=parent['base'],
                                     files=source['carrier_files']),
                openwrt=dict(url=source['url'], base=upstream, local_head=upstream,
                             changed_files=list(rows.values())))
    (directory / 'patches/openwrt.patch').write_bytes(files[OPENWRT] + files[RELEASES] + files[FLOWSENSE])
    (directory / 'patches/luci.patch').write_bytes(files[LUCI])
    config = directory / 'build.config'
    result = subprocess.run(['patch', '--silent', '--batch', '--forward', '--fuzz=0',
                             '--output=-', config], input=files[CONFIG], capture_output=True)
    if result.returncode:
        raise ValueError('Missing or incompatible TX7 build config')
    config.write_bytes(result.stdout)


def select(root, revision='r5'):
    if root.resolve() == ROOT and (ROOT / '.git').exists():
        raise ValueError('Select TX8 only in a separate exported source tree')
    spec = candidate(root, revision)
    directory = root / 'firmware'
    pin = directory / 'source-lock.json'
    lock = json.loads(pin.read_bytes())
    patch = (directory / 'tx8' / PROVIDER).read_bytes()
    if sha256(patch).hexdigest() != spec['provider_patch_sha256']:
        raise ValueError('TX8 provider patch differs from the candidate lock')
    if revision == 'r6':
        patches = [(name, (directory / 'tx8' / name).read_bytes(), spec[key])
                   for name, key in R6_PATCHES]
        if any(sha256(data).hexdigest() != pin for _, data, pin in patches):
            raise ValueError('TX8 radio or PPE patch differs from the candidate lock')
        select_mainline(root, lock, spec)
        for name, data, digest in patches:
            relative = overlay_path(name)
            output = directory / 'overlay/openwrt' / relative
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open('xb') as f:
                f.write(data)
            lock['openwrt']['changed_files'].append(
                dict(path=relative, mode='0o644', sha256=digest))
    else:
        substitute(directory / 'patches/openwrt.patch', '$(PKG_RELEASE)-r3', '$(PKG_RELEASE)-r5')
    version = directory / 'overlay/openwrt/version'
    cfg = directory / 'build.config'
    substitute(cfg, version.read_text().strip(), spec['version'])
    if sha256(cfg.read_bytes()).hexdigest() != spec['config_sha256']:
        raise ValueError('Unexpected TX8 config')
    version.write_text(spec['version'] + '\n')
    relative = 'target/linux/airoha/patches-6.18/' + PROVIDER
    output = directory / 'overlay/openwrt' / relative
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('xb') as f:
        f.write(patch)
    lock['openwrt']['changed_files'].append(dict(path=relative, mode='0o644',
                                           sha256=spec['provider_patch_sha256']))
    changed = {row['path']: row for row in lock['openwrt']['changed_files']}
    changed['version']['sha256'] = sha256(version.read_bytes()).hexdigest()
    changed[RECIPE]['sha256'] = spec['recipe_sha256']
    if revision == 'r6':
        if (len(changed) != len(lock['openwrt']['changed_files']) or
                changed[MT76]['sha256'] != spec['mt76_recipe_sha256']):
            raise ValueError('Inconsistent mainline changed file pins')
    for key in ('snapshot', 'build_directory', 'checked_npu_pair'):
        lock[key] = spec[key]
    lock.update(checked_npu_first_start='tx8', parent_source_lock=spec['parent'],
                production_selected=False, physical=False)
    pin.write_text(json.dumps(lock, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, default=ROOT / '.build/tx8-candidate')
    parser.add_argument('--revision', choices=REVISIONS, default='r5')
    args = parser.parse_args()
    out = args.destination.resolve()
    if not out.is_relative_to(ROOT / '.build') or out == ROOT / '.build':
        parser.error('Use a fresh subdirectory under .build')
    rev = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    out.mkdir(parents=True, exist_ok=False)
    # Export only tracked build sources. Never inherit private images, build
    # products, signing material, local configuration or prior receipts.
    with subprocess.Popen(['git', 'archive', rev, 'firmware', 'tests', 'tools',
                           'research/checkpoints', 'AGENTS.md', '.gitignore'],
                          cwd=ROOT, stdout=subprocess.PIPE) as archive:
        subprocess.run(['tar', '-x', '-C', out], stdin=archive.stdout, check=True)
        if archive.wait():
            raise RuntimeError('Incomplete source export')
    select(out, args.revision)
    print(f'TX8 candidate exported from {rev} to {out}')


if __name__ == '__main__':
    main()
