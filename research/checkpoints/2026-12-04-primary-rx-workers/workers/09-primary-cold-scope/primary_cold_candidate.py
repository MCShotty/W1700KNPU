#!/usr/bin/env python3
"""Observe the new primary detour on its own checked publication from cold reset."""
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from primary_cold_checks import (
    CALL_POINTS, ENTRY, EVENT_ID, PAIR as STAGE_PINS, STAGE, at, call_watch_bytes,
    canonical, check_copy, check_spans, closed_samples, compare_receipt, digest,
    jal_target, need, pc_counts, require_zero_counts,
)
from primary_cold_runtime import receipt_cli, sandbox_run, stage_boot_module

PRIMARY = STAGE.with_name('2026-12-04-primary-rx-workers')
PAIR_FILE = PRIMARY / 'PRIMARY_PAIR.json'
STAGE_PAIR_FILE = STAGE / 'STAGE_PAIR.json'
SCHEMA = 'rx-primary-candidate-cold-observer/v1'
SCOPE = 'new-primary-checked-publication/cold-closed-reset'
MARKER = 'PRIMARY_CANDIDATE_COLD_RESULT '

PAIR = dict(code='8831d0cda99c26b7007d0aa62db1348a9af521b90e9e6c2932dea5b0d88e4223',
            data_raw='c09799b36ec1d3099dc7c8885fdfbd930b2ab866ba4e463a5fa198881c0b7492',
            data_published='ddf97b914d72d76c341406292eaa1e4d920711f0c277f716be94c979abb73a1f')
SELECTED = dict(code='3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b',
                data_raw='0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf',
                data_published='63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6')
LINK = dict(site=ENTRY, entry=0x84055200, hook='6fa0b460', body_bytes=384,
            body_sha256='0cd9dbf15259e2ecea60c73fca9655cbd02cedb34e2967ae7f2c8c1709a3cc7c')
STAGE_PAIR_SHA = '0b7a7a3af054888b5a8dbf84d7ca032578f35fbddf788d2b8a2163b41e15a6ab'
STAGE_NAMES = ('stage_detour', 'stage_linked_body')
RANGE_NAMES = ('primary_linked_body', *STAGE_NAMES)


def check_runtime_pair(pins, code_sha, data_sha):
    need((code_sha, data_sha) == (pins['code'], pins['data_published']),
         'Wrong checked-loader CODE/runtime DATA for this publication')


def bind_publication(saved_bytes, proof, views):
    """Accept only the fresh checked C-loader result for this exact receipt."""
    need(canonical(proof) == saved_bytes, 'Fresh primary publication differs from PRIMARY_PAIR.json bytes')
    need(isinstance(proof, dict) and 'build' in proof and 'loader' in proof, 'Not a new-primary loader receipt')
    build, loader = proof['build'], proof['loader']
    need(all(build[k] == v for k, v in LINK.items()) and
         (build['code'], build['data']) == (PAIR['code'], PAIR['data_raw']) and
         (build['parent_code'], build['parent_data'], build['stage_pair']) ==
         (STAGE_PINS['code'], STAGE_PINS['data_raw'], STAGE_PAIR_SHA), 'Wrong new-primary build identity')
    need(proof['hardware'] is False and proof['installable'] is False and
         build['production_selected'] is False and loader['production_selected'] is False,
         'Wrong loader experiment mode')
    need(len(views) == 2, 'Expected selected and new-primary loader publications')
    result = []
    for name, pins, view in zip(('parent', 'candidate'), (SELECTED, PAIR), views, strict=True):
        row = loader['rows'][name]
        need(row['checked_pair'] is True and row['exposed'] is True and row['published'] is True and
             (row['result'], row['requests'], row['copies']) == (0, 2, 2), 'Not a successful checked C-loader row')
        need((row['code'], row['data'], row['copied'], row['runtime_data']) ==
             (pins['code'], pins['data_raw'], pins['code'], pins['data_published']), 'Wrong loader row identity')
        code, data = map(bytes, view)
        check_runtime_pair(pins, digest(code), digest(data))
        result.append((code, data))
    return tuple(result)


def stage_layout(saved_bytes, boot):
    # This is link/build metadata, NOT the old stage cold proof. primary_build
    # has already checked that its parent reproduces this build and that only
    # the primary hook and reserved body were added to parent CODE.
    need(digest(saved_bytes) == STAGE_PAIR_SHA, 'Wrong inherited STAGE_PAIR.json')
    layout = json.loads(saved_bytes)['build']
    need((layout['code'], layout['data'], layout['site'], layout['entry'], layout['resume']) ==
         (STAGE_PINS['code'], STAGE_PINS['data_raw'], boot.SITE, boot.ENTRY, boot.RESUME) and
         0 < layout['body_bytes'] <= LINK['entry'] - boot.ENTRY, 'Wrong inherited stage layout')
    return layout


def code_watches(code, base, stage):
    public, body = LINK['site'], LINK['entry']
    hook = at(code, base, public, 4)
    linked = at(code, base, body, LINK['body_bytes'])
    need(hook.hex() == LINK['hook'] and jal_target(public, hook, 0) == body, 'Wrong primary detour')
    need(digest(linked) == LINK['body_sha256'], 'Wrong primary linked body')
    site, target = stage['site'], stage['entry']
    stage_jump = at(code, base, site, 4)
    stage_body = at(code, base, target, stage['body_bytes'])
    need(jal_target(site, stage_jump, 0) == target and digest(stage_body) == stage['body_sha256'],
         'Wrong inherited stage detour or body')
    return {**{k: (CALL_POINTS[k][0], raw) for k, raw in call_watch_bytes(code, base).items()},
            'public_entry_a3f6': (public, hook), 'primary_linked_body': (body, linked),
            'stage_detour': (site, stage_jump), 'stage_linked_body': (target, stage_body)}


def copy_publication(cpu, image, code, data):
    """Same initial raw-copy layout as stage_boot, but with loader-published primary bytes."""
    regions = ((image.CODE, image.CODE_LIMIT, code), (image.SRAM, 0x8000, data))
    need(all(0 < len(payload) <= size for _, size, payload in regions), 'Invalid primary load extent')
    for base, size, payload in regions:
        cpu.mem_write(base, b'\xcc' * size)
        cpu.mem_write(base, payload)
    cpu.ctl_remove_cache(image.CODE, image.CODE + image.CODE_LIMIT)
    code_copy, data_copy = (check_copy(cpu, *region) for region in regions)
    check_runtime_pair(PAIR, code_copy['sha256'], data_copy['sha256'])
    return dict(code=code_copy, runtime_data=data_copy)


def inner(root):
    boot = stage_boot_module(root)
    boot.check_sandbox(root, root / STAGE)
    boot.check_sandbox(root, root / PRIMARY)
    from unicorn import UC_HOOK_CODE
    import reader_boot as rb

    need(Path(rb.__file__).resolve() == root / boot.RESET / 'reader_boot.py', 'Wrong reset harness')
    inputs = rb.scoped('ingress_inputs', root / boot.INGRESS)
    prior = rb.scoped('boot_candidate', root / boot.DELIVERY)
    build = rb.scoped('primary_build', root / PRIMARY)
    need(Path(build.__file__).resolve() == root / PRIMARY / 'primary_build.py' and
         Path(build.ROOT).resolve() == Path(inputs.ROOT).resolve() == root, 'Wrong build/reset checkout')
    parent = inputs.parent
    image, peer = parent.image, prior.raw.composition
    _, ingress_id, original = rb.read_reference(root, parent)
    ref_bytes = (root / boot.READER / 'READER_BOOT.json').read_bytes()
    need(digest(ref_bytes) == boot.READER_ID, 'Unqualified reader receipt')
    ref = json.loads(ref_bytes)
    need(ref['events'] == original and ref['ingress_receipt'] == ingress_id, 'Reader/native reference mismatch')

    saved = (root / PAIR_FILE).read_bytes()
    stage = stage_layout((root / STAGE_PAIR_FILE).read_bytes(), boot)
    with TemporaryDirectory(dir='/tmp') as td:
        views, proof = build.published(Path(td))
        (selected, _), (code, data) = bind_publication(saved, proof, views)
    plan, identity = data[0x6300:0x6330], data[0x63a0:0x63a8]
    request, size = struct.unpack('<II', plan[40:48])
    need(size == 256 and request != peer.native.REQUEST and any(identity) and
         data[0x6380:0x6394] == bytes(20), 'Not the provisioned plan/session')

    # Use the same project-registered observers on a fresh VM. No ELF or
    # symbol install after copy and no changes to native_boot or trace_worker.
    h, paths = rb.observers(root, parent, prior, request)
    poll = h.rv.symbols['npu_barrier_poll']
    need(hex(poll) == original['workers'][2]['pc'], 'Wrong barrier poll symbol')
    observed = code_watches(code, image.CODE, stage)
    watches = observed.copy()

    def watch(pc, n, expected=None):
        value = at(code, image.CODE, pc, n)
        actual = digest(value)
        need(expected is None or actual == expected, f'Wrong inherited code identity at {pc:#x}')
        watches[hex(pc)] = (pc, value)
        return actual

    manifest = json.loads((parent.i['RAW'] / 'manifest.json').read_bytes())
    sites = boot.gate_sites(manifest, selected, code, image.CODE, watch)
    watch(boot.WORKER, 2)
    watch(poll, 2)
    for pc in boot.ABSOLUTE.values():
        watch(pc, 8 if pc == boot.RESUME else 4)
    reader = ref['reader']
    watch(reader['site'], 4, reader['detour_sha256'])
    watch(reader['entry'], reader['body_bytes'], reader['body_sha256'])
    for helper in reader['helpers'].values():
        watch(helper['address'], 4, helper['prefix_sha256'])

    pre_reset = copy_publication(h.cpu, image, code, data)
    check_spans(h.cpu, watches.values())
    points = {k: (pc, len(raw)) for k, (pc, raw) in observed.items() if k not in RANGE_NAMES}
    ranges = {k: (observed[k][0], len(observed[k][1])) for k in RANGE_NAMES}
    with pc_counts(h.cpu, UC_HOOK_CODE, points=points, ranges=ranges) as counts:
        events, coordinator, trace, samples = boot.native_boot(h, paths, prior, peer, plan, identity, sites, poll)
    require_zero_counts(counts, points.keys() | ranges.keys())
    closed_samples(samples)
    need(events == original and rb.event_id(events) == rb.EVENT_ID == EVENT_ID, 'Native reset events diverged')
    check_spans(h.cpu, watches.values())
    h.check_hooks()
    return dict(schema=SCHEMA, scope=SCOPE, checked_publication=dict(via='primary_build.published', **PAIR),
                primary_pair=dict(sha256=digest(saved), inherited_stage_pair_sha256=STAGE_PAIR_SHA),
                pre_reset_copy=pre_reset,
                watch={k: dict(pc=hex(pc), size=len(raw), sha256=digest(raw)) for k, (pc, raw) in watches.items()},
                primary_pc_hits=dict(whole_native_boot={k: n for k, n in counts.items() if k not in STAGE_NAMES}),
                stage_hits=dict(detour=counts['stage_detour'], linked_body=counts['stage_linked_body']),
                parent_receipt=rb.PARENT_ID, ingress_receipt=ingress_id, reader_receipt=boot.READER_ID,
                compared=rb.event_id(events), coordinator=coordinator, hart3_gate=trace,
                admission_and_park=dict(admission=samples[-1]['admission'], samples=samples),
                pre_load_symbol_observers_only=True, post_load_elf=False, forced_ready=False,
                forced_irq=False, physical=False)


def compare_candidate_receipt(saved_bytes, fresh_cold):
    compare_receipt(saved_bytes, fresh_cold, SCHEMA, SCOPE)


def run(root):
    return sandbox_run(root, __file__, label='primary-cold-candidate', marker=MARKER, schema=SCHEMA, scope=SCOPE,
                       extra_paths=(PRIMARY,), required=(PAIR_FILE, STAGE_PAIR_FILE, PRIMARY / 'primary_build.py'))


def main():
    receipt_cli(__doc__, run, inner, compare_candidate_receipt, MARKER)


if __name__ == '__main__':
    main()
