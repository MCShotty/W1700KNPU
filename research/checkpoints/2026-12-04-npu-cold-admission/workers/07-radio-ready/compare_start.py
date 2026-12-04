#!/usr/bin/env python3
"""Read-only TX7 r7 / September MT7996 START ABI and post-WA poll comparison."""
import sys

# Use -B for launchers importing this file, and for test discovery.
sys.dont_write_bytecode = True

import argparse
from collections.abc import Mapping
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess

from start_cfg import POLL, POLL_FIELDS, R7_RADIO_SHA, R7_RESTART_POLL, ready_historical, ready_r7
from start_native import Code, need, observe_start, polls
from start_source import SOURCE_FILES, TAGS, View, fw_state_lines, recipe, transport

CHECK = Path('research/checkpoints/2026-12-04-radio-ready-unwind/EVIDENCE.json')
SELECTED = Path('.local/npu-build-scratch/native-c2/dec03-e5a5-tx3-audit/radio/mt76')  # source/asset view only
SQUASH = Path('.local/merge-nonoc-20260923/preflash-20260923/rootfs-1.bin')
ARCHIVE = 'mt76-2026.09.01~01367e60'
ZSTD = Path('.build/merged-openwrt/staging_dir/host/bin/zstd')
R7_MODULES = {
    'mt7996e.ko': R7_RADIO_SHA,
    'mt76.ko': '8a040f3bef89fcfe4863e5b643ff6358895e036d89765be0caca76421b571b62',
    'mt76-connac-lib.ko': 'd31505522029992b45f9c553f6ad35bc2e61ef1a4f8e180b11ffb32bbb7e9118',
}
MODULES = dict(R7_MODULES)  # names for the coordinator, not a receipt pin set or an override
TX6P2_MODULES = {
    'mt7996e.ko': '1499984eba34da20010c9e46c40b01dc92cf04a7bd7be2972a8ee279883add57',
    'mt76.ko': 'bf4234e280df22b7a7db0bd1e649dc4e19a0106aa76b431728051c464a963d89',
    'mt76-connac-lib.ko': 'd31505522029992b45f9c553f6ad35bc2e61ef1a4f8e180b11ffb32bbb7e9118',
    'airoha_npu.ko': 'b25e74a7abd43348317c1356d74d49fc26919f8a718bbec226470bfc6da20e29',
}
FILES = {
    'mt7996_rom_patch.bin': dict(bytes=37216, sha256='12e3b4cbb49bd175f8ef9be82f2bb36af47c441a645cc0be790b1f979fbae400'),
    'mt7996_wm.bin': dict(bytes=2666168, sha256='99020e57ff91fdee09b833f9d35f97ff70722d0ef32fa8b02f70c8d3c6f95592', build_time='20260721003035', version='____000000'),
    'mt7996_dsp.bin': dict(bytes=192688, sha256='7c4d3854fbac6a09b511a5894dbad84c1a09327d98732ddf078fe62a472d228d', build_time='20260721002848', version='____000000'),
    'mt7996_wa.bin': dict(bytes=510064, sha256='06106c918866c7ae3da47b27223da17030212a1a4adcb5c23871325291d06448', build_time='20260721002917', version='____000000'),
}
HIST = dict(revision='r36536-merged-288d79449f', kernel='6.18.52', board='gemtek,w1700k-ubi',
            fit='132a35c746e008345032d1c862ea1ace1ef7a27d87a3fd363b8225045554e670',
            rootfs='6249800d8d59b1a36a02a7e974581e4e3cf6defb52b1b8368234f7f0d5af301e',
            source_archive='983ba810fd6947c9c05bc3ce79ff8e383255115cd0273837d9f4a93f3cbd04da',
            mt7996e='678a4f350a7349ee28ef3585812381d106f0c31104634d2739b21cad75279ecd',
            mt76='9ef3d7c14b93a762a000154e7559c4f430bf8f90fbfa5fade8caedb95efd22f8',
            hardware_ready_inferred=True, direct_ready_register_capture=False,
            runtime_radio_file_hashes_measured=False, tx6p2_hardware=False, client_traffic=False,
            files=FILES, other_packaged_variants=False, duplicated_dmesg=True, same_boot_markers=list(TAGS),
            debugfs='/sys/kernel/debug/ieee80211/phy0/mt76/npu_state',
            binary=dict(section='.text', ready_poll='0xffac', error=-5, mcu_check='0x281c', mt76_check='0x2d20',
                        driver_debugfs_call='0x2e38', npu_state_create='0x1baac', success_edges_individually_required=True))
PINS = dict(source_lock='644bab4d1a756a99484ce1842a1834a3f3379b8bf78e6814400061e758c3c1ee', modules=TX6P2_MODULES,
            predecessor='528ae3d2bbd7c8cb5f1dc713ad9f45d46647bcb4b4f5b6fbd7b696d8a2f323c4',
            historical=HIST, current_board=False, current_fit=False, physical_drain=False,
            runs=dict(chain=dict(poll=dict(reads=101, sleeps=101, success=False), mcu_error=-5, pci_error=-5,
                                 result='2053b0a27e6beb275ac8af6e4960119942eefc8829f43569ece13d30776b5090',
                                 transfer_trace='cd8be73fe27409253c9b4e4d8d5e1caca2f7b3475126ddad6572d9b38aeac8eb'),
                      hold=dict(poll=None, mcu_error=-12, pci_error=-12,
                                result='e5fbd0400cf44551625ff3bb10772eee5394f3c4e79356ae98d43372fbfa41cd',
                                transfer_trace='fafebe1073e9634c8adc7d8a7f9aa88850075146558867d8bfcea9972297748b')))
ROOTFS_MEMBERS = (frozenset('lib/modules/6.18.52/' + n for n in R7_MODULES)
                  | frozenset('lib/firmware/mediatek/mt7996/' + n for n in FILES))
ARCHIVE_MEMBERS = frozenset(SOURCE_FILES) | frozenset('firmware/mt7996/' + n for n in FILES)


def match(got, expected, key='receipt'):
    need(type(got) is type(expected), 'wrong type at ' + key)
    if isinstance(expected, dict):
        for name, value in expected.items():
            need(name in got, 'missing ' + key + '.' + name)
            match(got[name], value, key + '.' + name)
    elif isinstance(expected, list):
        need(len(got) == len(expected), 'wrong count at ' + key)
        for i, value in enumerate(expected):
            match(got[i], value, f'{key}[{i}]')
    else:
        need(got == expected, 'contradiction at ' + key)


def receipt_result(d):
    match(d, PINS)
    return dict(scope='projection of s5 pinned receipt fields, not a rerun or a raw log verifier',
                tx6p2=dict(revision='r38728-merged-3e2654d3e6-tx6p2', kernel='6.18.64',
                           module_sha256=dict(TX6P2_MODULES), chain=PINS['runs']['chain'], hold=PINS['runs']['hold'],
                           chain_masked_word=1, radio_peer='model', wire_reply_from_device_observed=False,
                           poll_contract=dict(driver_register_argument=0xe00f0, bit_mask=7, match=7,
                                              timeout_ms=1000, tick_ms=10, expiry=-5,
                                              scope='prior TX6p2 host call; 7 is the requested match, not a ready read',
                                              evidence='s5 chain/hold; s7:63-67 target 7 and modeled read 1')),
                historical=dict(revision=HIST['revision'], evidence='same-boot debugfs + required CFG edges (s5)',
                                decision='ready pass inferred', direct_ready_sample=None,
                                binary=HIST['binary'], physical_boots=1), packaged_generic_images=FILES)


def boundary():
    return dict(first_missing_device_start_edge='acceptance/execution of the typed START and device-originated solicited completion, starting with WM',
                next_at_ready_checkpoint='same-owner WA START/completion, then actual 0x7996 radio-originated low bits 7 at 0xe00f0; neither observed on TX7',
                sequence_change='host TXD sequence generation and the RX match are separate from readiness; neither executes here',
                reply_change='RX dispatch must enqueue/wake the waiter and match the request sequence; no device EID or reply bytes supplied',
                ready_change='device initialization must change the field; the writer is unverified, not an NPU READY word or host dequeue',
                without_modeled_replies='no fresh device progression inferred past a waiting exchange; packer stops before send',
                current_ready_sample=None, current_board=False, current_fit=False, physical_drain=False,
                on_air_or_external_radio=False)


def fname(tag):
    return f'mt7996_{tag.lower()}.bin'


def digest(data):
    return sha256(data).hexdigest()


@contextmanager
def regular(path):
    # Allow symlinks to local regular artifacts, not devices or blocking inputs.
    before = path.stat()
    need(stat.S_ISREG(before.st_mode), 'not a regular input: ' + path.name)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as f:
        now = os.fstat(f.fileno())
        need(stat.S_ISREG(now.st_mode) and (now.st_dev, now.st_ino) == (before.st_dev, before.st_ino),
             'input changed on open: ' + path.name)
        yield f


def read(path, limit):
    with regular(path) as f:
        b = f.read(limit+1)
    need(0 < len(b) <= limit, 'empty or excessive input: ' + path.name)
    return b


@contextmanager
def pinned_fd(path, expected):
    with regular(path) as f:
        def version():
            s = os.fstat(f.fileno())
            return s.st_size, s.st_mtime_ns, s.st_ctime_ns
        before = version()
        h = sha256()
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
        need(version() == before and h.hexdigest() == expected, 'wrong pin or changed artifact: ' + path.name)
        f.seek(0)
        yield f.fileno()
        need(version() == before, 'artifact changed during member reads: ' + path.name)


def extract(root, fd, member, *, archive=False, limit=8 << 20):
    need(member in (ARCHIVE_MEMBERS if archive else ROOTFS_MEMBERS), 'member not allowlisted: ' + member)
    ref = f'/proc/self/fd/{fd}'
    args = (['tar', '--use-compress-program=' + shlex.quote(str(root/ZSTD)), '-xOf', ref, '--', ARCHIVE + '/' + member]
            if archive else ['unsquashfs', '-processors', '1', '-cat', ref, member])
    env = {k: v for k, v in os.environ.items() if k not in ('TAR_OPTIONS', 'UNSQUASHFS_OPTIONS')}
    out = subprocess.check_output(args, pass_fds=(fd,), timeout=45, stdin=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, env=env)
    need(0 < len(out) <= limit, 'missing/excessive archive member: ' + member)
    return out


def same_image(tag, current, old, archived):
    name = fname(tag)
    want = FILES[name]
    need(len(current) == want['bytes'] and current == old == archived and digest(current) == want['sha256'],
         'wrong generic image/type pin: ' + name)
    if tag != 'ROM_PATCH':
        tail = current[-36:]
        need(tail[7:17].rstrip(b'\0').decode('ascii') == want['version']
             and tail[17:32].rstrip(b'\0').decode('ascii') == want['build_time'], 'wrong RAM trailer metadata')


def radio_sites(radio, core, historical):
    start = radio.calls('mt76_connac_mcu_start_firmware')
    need(start, 'radio module has no linked START caller')
    located = polls(radio)
    xref = {tag: radio.literal_sites('mediatek/mt7996/' + fname(tag)) for tag in (*TAGS, 'ROM_PATCH')}
    if historical:
        ready = ready_historical(radio)
        helper = core.entries(POLL)
        need(len(helper) == 1, 'missing historical poll helper')
        at = int(helper[0]['pc'].split('+')[1], 16)
        need(all(core.word(at+off) == word for off, word in
                 ((0x74, 0xd63f0080), (0x78, 0x0a180000), (0x80, 0x6b17001f), (0x84, 0x54fffe21),
                  (0x8c, 0x52800020), (0xa8, 0x52800000))), 'changed historical masked-poll helper')
    else:
        ready = ready_r7(radio, located)
    inventory = []
    for row in located:
        site, helper = row['site'], row['helper']
        if (site, helper) == (ready['site'], ready['helper']):
            inventory.append(dict(site=site, helper=helper, role='normal post-WA', operands_in='ready'))
        elif not historical and (site['pc'], helper) == (f'.text+{R7_RESTART_POLL:#x}', POLL):
            inventory.append(dict(site=site, helper=helper, role='after restart command; excluded from post-WA comparison'))
        else:
            inventory.append(dict(row, role='other poll', operand_scope='linear diagnostics only'))
    return dict(poll_calls=inventory, ready=ready, start_calls=[radio.site(i) for i in start], image_literal_refs=xref,
                send=radio.entries('mt7996_mcu_send_message'), rx_dispatch=radio.entries('mt7996_mcu_rx_event'),
                parse=radio.entries('mt7996_mcu_parse_response'), queue=core.entries('mt76_mcu_rx_event'),
                poll_helper=core.entries(POLL), bus_read=radio.entries('mt7996_rr'))


def cohort(out, code, view, assets, *, historical):
    radio = code['mt7996e.ko']
    core = code['mt76.ko']
    lib = code['mt76-connac-lib.ko']
    out['module_sha256'] = {'mt7996e.ko': radio.sha256, 'mt76.ko': core.sha256, 'mt76-connac-lib.ko': lib.sha256}
    out['native_sites'] = sites = radio_sites(radio, core, historical)
    out['source_files_sha256'] = view.hashes
    out['driver_state_source'] = fw_state_lines(view)
    loader = view.function('mt7996_load_ram', optional=True)
    if loader:
        out['ram_loader_source'] = loader.excerpt()
    out['recipe'] = plan = recipe(view, assets)
    need(plan['trailer']['size'] == 36 and plan['trailer']['fields'].get('fw_ver') == [7, 10]
         and plan['trailer']['fields'].get('build_date') == [17, 15], 'source trailer does not match pinned metadata layout')
    # A deliberately non-symmetric ABI control; not a request to any device.
    out['observer_control'] = observe_start(lib, cid=plan['cid'], addr=0x12345678, option=0x01020304)
    out['start_by_type'] = typed = {}
    for tag, row in plan['images'].items():
        name = fname(tag)
        typed[tag] = dict(observe_start(lib, cid=plan['cid'], addr=row['start_addr'], option=row['option']),
                          image=name, image_sha256=FILES[name]['sha256'], image_literal_refs=sites['image_literal_refs'][tag],
                          host_requested_override_pc_candidate=row['host_requested_override_pc_candidate'],
                          separate_post_wa_poll_site=sites['ready']['site'] if tag == 'WA' else None)
    out['transport_source'] = tr = transport(view, plan['cid'])
    fill = tr['tx_header']['symbol']
    out['linked_transport_sites'] = dict(fill=(radio if fill == 'mt7996_mcu_send_message' else lib).entries(fill),
                                         fill_calls=[radio.site(i) for i in radio.calls(fill)],
                                         delivery_calls=[radio.site(i) for i in radio.calls('mt76_mcu_rx_event')])


def compare_rows(current, historical):
    def req(obj, tag):
        row = obj['start_by_type'][tag]
        return {k: row[k] for k in ('cid', 'addr', 'option', 'payload_le', 'payload_len', 'wait_for_reply')}
    a, b = (obj['native_sites']['ready'] for obj in (current, historical))
    poll = {k: dict(r7=a[k], historical=b[k], equal=a[k] == b[k] if type(a[k]) is type(b[k]) is int else None)
            for k in POLL_FIELDS}
    checks = [p['equal'] for p in poll.values()]
    same = False if False in checks else None if None in checks else True
    return dict(start_deltas={tag: dict(current=req(current, tag), historical=req(historical, tag)) for tag in TAGS
                              if req(current, tag) != req(historical, tag)},
                source_transport_matches={k: [r['text'] for r in current['transport_source'][k]['lines']]
                                              == [r['text'] for r in historical['transport_source'][k]['lines']]
                                          for k in ('tx_route', 'tx_header', 'rx_route', 'rx_queue', 'waiter', 'parser')},
                whole_modules={n: dict(r7=current['module_sha256'][n], historical=historical['module_sha256'][n],
                                       equal=current['module_sha256'][n] == historical['module_sha256'][n]) for n in R7_MODULES},
                comparison_chip='0x7996', mt7996_post_wa_poll_fields=poll, same_mt7996_post_wa_poll_fields=same,
                identical_start_does_not_prove_identical_device_reply_or_ready=True)


def selected_paths(mods, *, relative_to=None):
    """Accept a directory or the coordinator's exact-name map of paths and optional pins."""
    if isinstance(mods, (str, os.PathLike)):
        return {name: Path(mods)/name for name in R7_MODULES}
    need(isinstance(mods, Mapping) and mods.keys() == R7_MODULES.keys(), 'expected exactly the three named r7 module inputs')
    paths = {}
    for name, pin in R7_MODULES.items():
        entry = mods[name]
        if isinstance(entry, Mapping):
            need(set(entry) in ({'path'}, {'path', 'sha256'}), 'wrong module map entry: ' + name)
            need('sha256' not in entry or entry['sha256'] == pin, 'wrong claimed r7 pin: ' + name)
            entry = entry['path']
        elif isinstance(entry, (tuple, list)):
            need(len(entry) == 2 and entry[1] == pin, 'wrong claimed r7 pin: ' + name)
            entry = entry[0]
        need(isinstance(entry, (str, os.PathLike)) and bool(os.fspath(entry)), 'missing module path: ' + name)
        path = Path(entry)
        paths[name] = path if relative_to is None else relative_to/path
    return paths


def full(root, mods, result, *, selected_source=None, module_base=None):
    """Generate a fresh host-only result without writing a file or changing the input map."""
    paths = selected_paths(mods, relative_to=module_base)
    current = {name: Code(read(paths[name], 8 << 20), pin) for name, pin in R7_MODULES.items()}
    selected_root = root/SELECTED if selected_source is None else root/selected_source
    old_path = root/'.build/openwrt/dl'/(ARCHIVE + '.tar.zst')
    with pinned_fd(root/SQUASH, HIST['rootfs']) as squash, pinned_fd(old_path, HIST['source_archive']) as archive:
        old = {}
        anchor = {'mt7996e.ko': HIST['mt7996e'], 'mt76.ko': HIST['mt76']}
        for name in R7_MODULES:
            raw = extract(root, squash, 'lib/modules/6.18.52/' + name)
            # No separately recorded September connac digest in s5.
            old[name] = Code(raw, anchor[name] if name in anchor else digest(raw))
        assets = {}
        for tag in ('ROM_PATCH', *TAGS):
            name = fname(tag)
            rel = 'firmware/mt7996/' + name
            raw = read(selected_root/rel, FILES[name]['bytes'])
            same_image(tag, raw, extract(root, squash, 'lib/firmware/mediatek/mt7996/' + name),
                       extract(root, archive, rel, archive=True))
            assets[tag] = raw
        historical = View({rel: extract(root, archive, rel, archive=True, limit=1 << 20) for rel in SOURCE_FILES})
    selected = View({rel: read(selected_root/rel, 1 << 20) for rel in SOURCE_FILES})
    a = dict(cohort='TX7 r7', source_scope='local source view for argument derivation; not r7 binary/source correspondence')
    b = dict(cohort='September', source_scope='pinned September package archive; not proof of effective downstream source')
    cohort(a, current, selected, assets, historical=False)
    cohort(b, old, historical, assets, historical=True)
    result.update(current=a, historical=b, comparison=compare_rows(a, b),
                  old_connac=dict(sha256=old['mt76-connac-lib.ko'].sha256, anchor='pinned September rootfs member'),
                  input_containers=dict(september_rootfs=HIST['rootfs'], package_source_archive=HIST['source_archive']),
                  asset_recheck='four generic members match pinned local/archive/September filesystem bytes',
                  scope='native START packer prefixes and two isolated r7 poll-argument paths executed; September poll operands static',
                  r7_poll_argument_blocks_executed=True, loader_executed=False,
                  radio_response_injected=False, radio_send_executed=False, poll_executed=False, physical=False)


def no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        need(k not in out, 'duplicate JSON key: ' + k)
        out[k] = v
    return out


def read_json(path):
    return json.loads(read(path, 1 << 20), object_pairs_hook=no_duplicates)


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--repo', type=Path, default=Path.cwd(), help='canonical local repository root')
    cli.add_argument('--selected-source', type=Path, help='local mt76 source/firmware tree, relative to --repo if not absolute')
    group = cli.add_mutually_exclusive_group(required=True)
    group.add_argument('--receipt-only', action='store_true')
    group.add_argument('--current-modules', type=Path, help='directory with the three pinned r7 .ko files')
    group.add_argument('--module-map', type=Path, help='JSON module name to path or {path, sha256}; paths relative to the map')
    args = cli.parse_args(argv)
    root = args.repo.resolve()
    report = dict(schema=3, boundary=boundary(), radio_response_injected=False, read_only=True, host_observation=None)
    try:
        report['receipt'] = receipt_result(read_json(root/CHECK))
        if not args.receipt_only:
            mods, base = args.current_modules, None
            if args.module_map is not None:
                mods, base = read_json(args.module_map), args.module_map.absolute().parent
                need(type(mods) is dict, 'module map must be a JSON object')
            host = {}
            full(root, mods, host, selected_source=args.selected_source, module_base=base)
            report['host_observation'] = host
        report['scope'] = 'receipt only' if args.receipt_only else 'pinned r7 and September host comparison'
        rc = 0
    except (ValueError, OSError, ImportError, subprocess.SubprocessError) as err:
        report['refused'] = str(err)
        rc = 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return rc


if __name__ == '__main__':
    sys.exit(main())
