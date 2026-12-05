"""Join the existing W23/W24 receipts to caller bytes; never run guest code.

Use actual_inputs() to read the host's files and join() to validate them.
All report PCs are RV32 virtual addresses (JSON integers), not endpoints.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from w24_caller_static import (
    BASE, BODY, CALLER_LINKS, DELAY, DISPATCH, EvidenceError, FORWARD,
    HART2_ENTRY, Image, MASK, POP, PUBLIC, PUBLISH, WORKER, Window,
    need, require_edge, worker_callers, writer,
)

W24_DIR = Path('research/checkpoints/2026-12-05-npu-outer-service')
W23_DIR = Path('research/checkpoints/2026-12-05-npu-band-handoff')
NAMES = dict(pair='PAIR.json', boot='BOOT.json', service='SERVICE.json',
             linked='LINKED.json', full_pair='FULL_PAIR.json', w23_boot='BOOT.json',
             outer='OUTER.json')
ACTUAL_ENV = ('W24_ROOT', 'W24_HERE', 'W23_HERE', 'W24_PARENT_CODE', 'W24_CHILD_CODE')
# Hash exact file bytes, including the newline. Anchors are recorded by the
# downstream receipts (s8/s9/s10 for pair, s7 for full_pair, s8 for w23_boot).
ANCHORS = {
    'pair': 'a03599acd4adafbceea542b895d4e49ffb9b7b216862da926f65f731f4fc8a2f',
    'full_pair': 'ef01e25143a354b15482e8a027e7eea12a6088ab24e59046d8a221ce86b30fe2',
    'w23_boot': 'ba440f0dc77ab81641183547d4f3bc70d13e2e8dbad7affd7aa6021fde01819a',
}
HEX = re.compile(r'[0-9a-f]{64}\Z')
SECTION_PLAN = {
    '.outer_entry': ('w24_public_rx', PUBLIC, 4),
    '.outer_dispatch': ('w24_dispatch', DISPATCH, 20),
    '.outer_text': ('w24_rx_service', BODY, 490),
}
EXTERNALS = dict(native_empty_diag=DELAY, native_pop_id=POP, native_put_id=0x84004B96,
                 w23_band_forward=FORWARD, w23_band_publish=PUBLISH,
                 w24_native_after_first=PUBLIC + 4)
HELPERS = {'empty-delay': DELAY, 'pop': POP, 'forward': FORWARD, 'publish': PUBLISH}
# s9's ordinary cases witness these sites. They are criteria for coverage,
# not a source of targets for the decoder. The native window is only a prefix
# ending at the last documented helper continuation, not a claimed RX_END.
NATIVE_PREFIX_END = 0x84009FBC
WITNESSES = {
    'parent': {0x84009E74: 'pop', 0x84009EB6: 'forward', 0x84009F58: 'publish',
               0x84009F9E: 'publish', 0x84009FB8: 'empty-delay'},
    'child': {0x840588B8: 'pop', 0x84058902: 'forward', 0x84058966: 'publish',
              0x840589D2: 'publish', 0x840589A4: 'empty-delay'},
}
STARTUP_SITES = dict(hart2_entry=HART2_ENTRY, worker=WORKER,
                     gate_core2_startup_site=2214653054, gate_core2_startup=2214876996)
CLOSED_SITES = dict(rx_service=PUBLIC, gate_core2_outer_site=2214653122,
                    gate_core2_outer=2214877304, gate_core2_idle_site=2214653158,
                    gate_core2_idle=2214877604, original_publish=0x8400F1B4,
                    original_writer=0x8400F1EA, source_publish=PUBLISH, source_writer=FORWARD)
W24_SITES = dict(outer_dispatch=DISPATCH, outer_c=BODY)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _hex(value, label):
    need(type(value) is str and HEX.fullmatch(value) is not None, f'{label}: expected SHA-256')
    return value


def _uint(value, label, maximum=MASK):
    need(type(value) is int and 0 <= value <= maximum, f'{label}: expected unsigned integer')
    return value


def _pairs(items):
    out = {}
    for k, v in items:
        need(k not in out, f'duplicate JSON key {k!r}')
        out[k] = v
    return out


def _bad_json_constant(value):
    raise EvidenceError(f'non-JSON constant {value}')


def _json(key, raw):
    need(type(raw) is bytes, f'{key}: missing original JSON bytes')
    try:
        doc = json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs,
                         parse_constant=_bad_json_constant)
    except (ValueError, UnicodeError) as exc:
        raise EvidenceError(f'{key}: {exc}') from exc
    need(type(doc) is dict, f'{key}: expected a JSON object')
    return doc


def _read(path, label, cap):
    try:
        mode = path.stat().st_mode
        need(stat.S_ISREG(mode), f'{label}: not a regular local file: {path}')
        with path.open('rb') as source:
            raw = source.read(cap + 1)
        need(0 < len(raw) <= cap, f'{label}: unsupported file size: {path}')
        return raw
    except OSError as exc:
        raise EvidenceError(f'{label}: cannot read {path}: {exc}') from exc


def _load(documents, parent_code, child_code):
    """Build the plain input mapping from exact bytes (also used by unit tests)."""
    result = {k: _json(k, documents[k]) for k in NAMES}
    return dict(result, receipt_bytes=dict(documents), parent_code=parent_code, child_code=child_code)


def actual_inputs(*, root=None, w24_here=None, w23_here=None, parent_code=None, child_code=None,
                  environ=None):
    """Return decoded JSON objects, their original bytes, and two raw code blobs.

    Explicit keyword paths override the corresponding environment variables;
    unset receipt directories default to their catalogue paths below W24_ROOT.
    Raw code paths are mandatory. All relative paths except root are relative
    to root. No import-time reads and no discovery/build/extraction of images.
    """
    env = os.environ if environ is None else environ
    root = Path(root if root is not None else env.get('W24_ROOT') or Path.cwd()).absolute()

    def path(choice, var, default=None):
        chosen = choice if choice is not None else env.get(var) or default
        need(chosen is not None and chosen != '', f'{var}: supply a local path')
        p = Path(chosen)
        return p if p.is_absolute() else root / p

    here = path(w24_here, 'W24_HERE', W24_DIR)
    w23 = path(w23_here, 'W23_HERE', W23_DIR)
    pcode = path(parent_code, 'W24_PARENT_CODE')
    ccode = path(child_code, 'W24_CHILD_CODE')
    paths = {k: (here if k in ('pair', 'boot', 'service', 'linked') else w23) / filename
             for k, filename in NAMES.items()}
    docs = {k: _read(p, k, 8 << 20) for k, p in paths.items()}
    out = _load(docs, _read(pcode, 'W24_PARENT_CODE', 16 << 20),
                _read(ccode, 'W24_CHILD_CODE', 16 << 20))
    out['paths'] = {k: str(v) for k, v in dict(paths, parent_code=pcode, child_code=ccode).items()}
    return out


def _same(a, b):
    # Unlike Python's dict equality this does not compare True with 1 as equal.
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def _identity(inputs, pins):
    raw = inputs['receipt_bytes']
    need(set(raw) == set(NAMES), 'unexpected receipt set')
    digests = {}
    for k in NAMES:
        doc = _json(k, raw[k])
        need(_same(doc, inputs[k]), f'{k}: decoded JSON does not match supplied bytes')
        digests[k] = sha(raw[k])
    for k, digest in pins.items():
        need(digests[k] == digest, f'{k}: does not match the checkpoint SHA-256 anchor')
    return digests


def _loader_row(pair, role, code, data, label):
    row = pair['loader']['rows'][role]
    need(pair['loader']['production_selected'] is False and row['checked_pair'] is True
         and row['exposed'] is True and row['published'] is True
         and _same(row['result'], 0) and _same(row['copies'], 2)
         and row['code'] == row['copied'] == code and row['data'] == data,
         f'{label}: not the corresponding checked/copy-published cohort')
    return _hex(row['runtime_data'], f'{label}.runtime_data')


def _section(image, row, pc, size, label):
    need(_same([row['pc'], row['bytes']], [pc, size]), f'{label}: wrong placement or length')
    digest = sha(image.region(pc, size))
    need(row['sha256'] == digest, f'{label}: bytes do not match section SHA-256')
    return dict(pc=pc, bytes=size, sha256=digest)


def _guard(window):
    """Optional static classification of the small unsigned two-word guard.

    Recognize equivalent base-RV32 encodings without testing guessed inputs.
    The observed route and the source policy do not depend on recognizing the
    predicate; for an unrecognized predicate no exhaustive claim is emitted.
    """
    first, second = window.words.get(DISPATCH), window.words.get(DISPATCH + 4)
    if not first or not second or first.size != 4 or second.size != 4:
        return None
    branch = window.controls.get(second.pc)
    if branch is None or branch.kind != 'branch' or branch.target != DISPATCH + 12:
        return None
    d = writer(first)
    if not hasattr(d, 'rd') or d.rd not in (5, 6, 7, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31):
        return None
    lhs, rhs, condition = (second.bits >> 15) & 31, (second.bits >> 20) & 31, (second.bits >> 12) & 7
    if d.op == 'li' and ((d.imm, condition, lhs, rhs) in ((2, 7, 10, d.rd), (1, 6, d.rd, 10))):
        return 'unsigned bound; fallback exactly for a0 >= 2'
    if d.inputs == (10,) and {lhs, rhs} == {0, d.rd}:
        if (d.op, d.imm, condition) in (('sltiu', 2, 0), ('srli', 1, 1), ('andi', -2, 1)):
            return 'unsigned bound; fallback exactly for a0 >= 2'
    return None


def _wrap(inputs, digests, parent, child):
    build, linked = inputs['pair']['build'], inputs['linked']
    need(_same(build['source_selectors'], [0, 1]) and _same(build['externals'], EXTERNALS)
         and build['fallback'] == 'original first instruction then native +4',
         'PAIR has a different public selector/ABI design')
    need(linked['physical'] is False and linked['pair'] == digests['pair']
         and linked['elf'] == _hex(build['elf'], 'build.elf')
         and linked['manifest'] == _hex(build['manifest'], 'build.manifest'),
         'LINKED does not reference this PAIR, link manifest and ELF identity')
    need(set(build['sections']) == set(SECTION_PLAN)
         and set(linked['ghidra']) == {sym for sym, _, _ in SECTION_PLAN.values()},
         'unexpected W24 linked sections')
    sections = {}
    for name, (symbol, pc, length) in SECTION_PLAN.items():
        sec = sections[name] = _section(child, build['sections'][name], pc, length, name)
        gh = linked['ghidra'][symbol]
        need(_same([gh['pc'], gh['bytes'], gh['section_sha']], [pc, length, sec['sha256']]),
             f'LINKED/{symbol}: section bytes/coordinates do not match PAIR and child')
        _hex(gh['assembly'], f'LINKED/{symbol}.assembly')
        _hex(gh['pseudocode'], f'LINKED/{symbol}.pseudocode')
        need(isinstance(gh['evidence_id'], str) and gh['evidence_id'].startswith('ev_'),
             f'LINKED/{symbol}: invalid evidence identifier')
        _hex(gh['evidence_id'][3:], f'LINKED/{symbol}.evidence_id')

    # Prove the firmware delta is confined to the recorded splice and page.
    end = BASE + len(parent.code)
    need(len(child.code) == len(parent.code), 'parent/child loader code sizes differ')
    cursor = BASE
    for sec in sorted(sections.values(), key=lambda s: s['pc']):
        pc = sec['pc']
        need(parent.region(cursor, pc - cursor) == child.region(cursor, pc - cursor),
             f'unrecorded code change before section at {pc:#x}')
        cursor = pc + sec['bytes']
    need(parent.region(cursor, end - cursor) == child.region(cursor, end - cursor),
         'unrecorded code change after W24 sections')

    public = Window(child, PUBLIC, PUBLIC + 4)
    selector = Window(child, DISPATCH, BODY)
    enter = require_edge(public, PUBLIC, DISPATCH, 0, 'public veneer')
    to_body = require_edge(selector, DISPATCH + 8, BODY, 0, 'ordinary selector tail')
    need(parent.word(PUBLIC).size == 4 and parent.region(PUBLIC, 4) == child.region(DISPATCH + 12, 4),
         'selector fallback does not restore the parent first word')
    fallback = require_edge(selector, DISPATCH + 16, PUBLIC + 4, 0, 'native fallback rejoin')
    return dict(sections=sections, manifest_sha256=linked['manifest'], elf_sha256=linked['elf'],
                selectors_declared=[0, 1], static_guard=_guard(selector),
                normal_no_link_transfers=[enter.record(), to_body.record()],
                fallback_no_link_transfer=fallback.record(), fallback_observed=False)


def _cold(doc, kind, code_rows):
    """Read the recorded counters. Do not manufacture counters for other PCs."""
    w24 = kind == 'w24'
    schema, scope = ('w24-outer-cold/v1', 'two-loader-resets/normal-cold/no-service-injection') if w24 else (
        'w23-band-cold/v1', 'three-loader-resets/closed-worker/normal-cpu-only')
    need(doc['schema'] == schema and doc['scope'] == scope
         and doc['physical'] is False and doc['forced_ready'] is False and doc['observer_writes'] is False,
         f'{kind} BOOT: not the documented closed, non-injected capture')
    absent = dict(CLOSED_SITES, **(W24_SITES if w24 else {}))
    sites = dict(STARTUP_SITES, **absent)
    need(all(_same(doc['sites'].get(name), pc) for name, pc in sites.items()),
         f'{kind} BOOT: watched-site coordinates differ')
    need(len(doc['cohorts']) == len(code_rows), f'{kind} BOOT: wrong number of resets')
    seen, report = set(), {}
    for name, row in doc['cohorts'].items():
        label = f'{kind} BOOT/{name}'
        pre = row['pre']['code']
        code = _hex(pre['sha256'], label + '.code')
        need(code in code_rows and code not in seen, f'{label}: different or repeated code identity')
        role, size, runtime = code_rows[code]
        need((not w24 or name == role) and _same(pre['base'], BASE)
             and _uint(pre['bytes'], label + '.bytes') == size,
             f'{label}: wrong code layout or cohort label')
        ram = _hex(row['pre']['runtime_data']['sha256'], label + '.runtime_data')
        need(runtime is None or ram == runtime, f'{label}: wrong checked runtime-data identity')
        seen.add(code)
        observed = row['observed_sites']
        need(all(_uint(observed.get(k), f'{label}.{k}') > 0 for k in STARTUP_SITES),
             f'{label}: missing positive hart2 startup control')
        need(all(_same(observed.get(k), 0) for k in absent), f'{label}: no proof of service nonentry')
        first = row['first_site_per_hart']
        need(type(first) is list, f'{label}: invalid first-site observations')
        for hit in first:
            need(type(hit) is list and len(hit) == 3, f'{label}: malformed first-site row')
            hart, site, pc = hit
            need(_uint(hart, label + '.hart', 7) < 8 and site in doc['sites']
                 and _same(doc['sites'][site], pc)
                 and _uint(observed.get(site), f'{label}.{site}') > 0
                 and pc not in CALLER_LINKS, f'{label}: contradictory first-site row')
        need(all(any(_same(hit, [2, site, pc]) for hit in first) for site, pc in STARTUP_SITES.items()),
             f'{label}: no first-site witness on hart 2')
        samples = row['parked_samples']
        need(type(samples) is list and samples and all(_same(s['admission'], 0) and _same(s['parked'], [1] * 8)
                                                       for s in samples), f'{label}: not closed samples')
        report[name] = dict(code_sha256=code, runtime_data_sha256=ram,
                            positive_startup_counts={k: observed[k] for k in STARTUP_SITES},
                            watched_zero_counts={k: observed[k] for k in absent},
                            public_entry_observed=False)
    return report


def _comparison_flags(doc, completion_key):
    need(doc['physical'] is False and doc['irq_synthesized'] is False
         and doc[completion_key] is False and _same(doc['modeled_callees'], [])
         and _same(doc['modeled_instruction_inputs'], {'mhartid': 2}),
         'unexpected standalone/service observation scope or modeling')


def _case_summaries(raw_cases, count_key):
    need(type(raw_cases) is dict and raw_cases, 'empty callable case inventory')
    out = {}
    for name, case in raw_cases.items():
        count = _uint(case[count_key], name + '.event_count')
        need(count > 0, f'{name}: missing events')
        _uint(case['returned'], name + '.returned', 1)
        out[name] = dict(ordered_sha256=_hex(case['ordered'], name + '.ordered'), event_count=count,
                         returned=case['returned'])
    return out


def _standalone(inputs, digests, parent_sha, child_sha, wrapped):
    out = inputs['outer']
    _comparison_flags(out, 'engine_retirement_observed')
    old, build = out['build'], inputs['pair']['build']
    retail = _hex(out['parent'], 'OUTER.parent')
    proposal = _hex(old['text_sha256'], 'OUTER.build.text_sha256')
    elf = _hex(old['elf_sha256'], 'OUTER.build.elf_sha256')
    source = _hex(old['sources']['routine.c'], 'OUTER.build.sources.routine.c')
    need(out['active_outer'] == 'native' and out['linked_into_candidate'] is False
         and old['vma'] == '0x85280000' and _same(old['text_bytes'], 522)
         and _same(old['function_bytes'], old['text_bytes']) and source == build['worker_source']
         and retail not in (parent_sha, child_sha)
         and proposal != wrapped['sections']['.outer_text']['sha256'] and elf != wrapped['elf_sha256'],
         'OUTER is not the separate W23 standalone proposal')
    return dict(receipt_sha256=digests['outer'], native_image_sha256=retail,
                proposal_text_sha256=proposal, proposal_elf_sha256=elf, proposal_vma=old['vma'],
                shared_source_sha256=source, linked_into_candidate=False,
                cases=_case_summaries(out['cases'], 'events'))


def _integrated(inputs, digests, images, keys, wrapped):
    service = inputs['service']
    _comparison_flags(service, 'engine_completion_observed')
    need(service['pair'] == digests['pair'] and service['parent'] == keys['parent']
         and service['child'] == keys['child'] and service['entry'] == 'normal RV32 caller to original public address',
         'SERVICE does not describe the two checked code identities and the ordinary entry')
    windows = dict(parent=Window(images['parent'], PUBLIC, NATIVE_PREFIX_END),
                   child=Window(images['child'], BODY, BODY + wrapped['sections']['.outer_text']['bytes']))
    routes = dict(parent=[PUBLIC], child=[PUBLIC, DISPATCH, BODY])
    summary = _case_summaries(service['cases'], 'event_count')
    selectors, links = set(), {side: {} for side in windows}
    for case_id, case in service['cases'].items():
        label = f'SERVICE/{case_id}'
        a0, a1 = _uint(case['ring'], label + '.selector', 1), _uint(case['budget'], label + '.budget')
        selectors.add(a0)
        need(_same(case['entries'], routes) and set(case['calls']) == set(windows)
             and set(case['profile']) == set(windows), f'{label}: wrong ordinary entry routes/sides')
        delay = _uint(case['empty_delay_stores'], label + '.empty_delay_stores')
        actors = {}
        for side, window in windows.items():
            profile, records = case['profile'][side], case['calls'][side]
            selector_ok = (_same(profile.get('selector'), {'2': 0, '4': 4}) if side == 'child'
                           else 'selector' not in profile)
            need(_same(profile.get('caller'), {'2': 0, '4': 2}) and selector_ok,
                 f'{label}/{side}: not the recorded ordinary caller/selector profile')
            need(type(records) is list, f'{label}/{side}: missing call records')
            rows, roles, sites = [], set(), set()
            for row in records:
                need(type(row) is list and len(row) == 4, f'{label}/{side}: malformed helper record')
                name, pc, target, link = row
                pc, link = _uint(pc, label + '.pc'), _uint(link, label + '.link')
                need(name in HELPERS and _same(target, HELPERS[name]) and pc not in sites,
                     f'{label}/{side}: unexpected, duplicate or mislabelled helper')
                edge = require_edge(window, pc, target, 1, f'{label}/{side}/{name}', link)
                rows.append([name, pc, target, link])
                links[side][pc] = dict(edge.record(), helper=name)
                sites.add(pc)
                roles.add(name)
            need(set(profile).intersection(HELPERS) == roles,
                 f'{label}/{side}: helper profile and calls disagree')
            need(delay == (150 if 'empty-delay' in roles else 0), f'{label}/{side}: delay evidence disagrees')
            actors[side] = rows
        need({r[0] for r in actors['parent']} == {r[0] for r in actors['child']},
             f'{label}: different helper roles in paired runs')
        summary[case_id].update(a0=a0, a1=a1, helper_records=actors)
    need(selectors == {0, 1}, 'SERVICE does not witness both normal selectors')
    for side, witnesses in WITNESSES.items():
        need(all(links[side].get(pc, {}).get('helper') == role for pc, role in witnesses.items()),
             f'SERVICE/{side}: missing documented helper call sites')
    return dict(receipt_sha256=digests['service'], linked_receipt_sha256=digests['linked'],
                code_sha256=keys, ordinary_fixture_caller=True, worker_executed_by_this_tool=False,
                routes=routes, wrapper=wrapped, selectors_observed=sorted(selectors),
                helpers={side: [table[pc] for pc in sorted(table)] for side, table in links.items()},
                cases=summary, production_selected=False)


def _join(inputs, pins):
    """Exact schema join; private pin parameter permits independent unit fixtures."""
    try:
        digests = _identity(inputs, pins)
        pair, full, boot, previous = (inputs[k] for k in ('pair', 'full_pair', 'boot', 'w23_boot'))
        build, old = pair['build'], full['build']
        images = {side: Image(inputs[side + '_code']) for side in ('parent', 'child')}
        parent, child = images['parent'], images['child']
        keys = {side: sha(image.code) for side, image in images.items()}
        need(keys['parent'] != keys['child'] and build['parent_code'] == old['code'] == keys['parent']
             and build['code'] == keys['child'] and build['parent'] == previous['full_pair'] == digests['full_pair']
             and boot['pair'] == digests['pair'] and boot['previous'] == digests['w23_boot']
             and previous['publisher_pair'] == old['parent'] and pair['physical'] is False
             and pair['production_selected'] is False, 'PAIR/BOOT roles, upstream identity or raw code hashes disagree')
        pdata, cdata = _hex(old['data'], 'FULL_PAIR.data'), _hex(build['data'], 'PAIR.data')
        need(pdata == build['parent_data'] and pdata != cdata, 'wrong parent/child data receipt identity')
        runtime_parent = _loader_row(full, 'candidate', keys['parent'], pdata, 'W23 candidate (W24 parent)')
        runtime_child = _loader_row(pair, 'candidate', keys['child'], cdata, 'W24 candidate')
        need(runtime_child == _loader_row(pair, 'repeated', keys['child'], cdata, 'W24 repeated'),
             'W24 repeated runtime-data identity differs')

        need(_same(build['caller_links'], {hex(k): hex(v) for k, v in CALLER_LINKS.items()}),
             'PAIR caller claims do not match the documented sites and continuations')
        callers = {side: worker_callers(image) for side, image in images.items()}
        window_bytes = parent.region(WORKER, HART2_ENTRY - WORKER)
        need(window_bytes == child.region(WORKER, HART2_ENTRY - WORKER) and callers['parent'] == callers['child'],
             'worker caller window was changed')
        wrapped = _wrap(inputs, digests, parent, child)
        forward = _section(parent, old['sections']['.forward_text'], FORWARD, 514, 'W23 forward text')
        _section(parent, old['sections']['.forward_constants'], FORWARD + 516, 56, 'W23 forward constants')
        _section(parent, old['sections']['.forward_call'], 0x84009EB6, 4, 'W23 forward call')
        need(forward['sha256'] == sha(child.region(FORWARD, 514)), 'C forward bytes differ')
        publish = dict(pc=PUBLISH, bytes=48, sha256=sha(parent.region(PUBLISH, 48)))
        need(publish['sha256'] == sha(child.region(PUBLISH, 48)), 'C publisher bytes differ')
        wrapped['inherited_c_helpers'] = dict(forward=forward, publish=publish)

        standalone = _standalone(inputs, digests, keys['parent'], keys['child'], wrapped)
        retail = standalone['native_image_sha256']
        publisher = _hex(old['parent_code'], 'FULL_PAIR.parent_code')
        need(len({keys['parent'], retail, publisher}) == 3 and keys['child'] not in (retail, publisher),
             'aliased W23/W24 code identities')
        n = len(parent.code)
        cold_w23 = _cold(previous, 'w23', {keys['parent']: ('full', n, runtime_parent),
                                          publisher: ('publisher', n, None), retail: ('retail', n, None)})
        cold_w24 = _cold(boot, 'w24', {keys['parent']: ('parent', n, runtime_parent),
                                     keys['child']: ('child', n, runtime_child)})
        integrated = _integrated(inputs, digests, images, keys, wrapped)
        for edge in callers['parent']['edges']:
            args = edge['arguments']
            abi = (args['a0']['value'], args['a1']['value'])
            # Matching inputs to a separate real-code fixture do not supply
            # missing worker reachability or an observed worker return.
            edge['same_abi_service_cases'] = None if None in abi else [
                name for name, case in sorted(integrated['cases'].items()) if (case['a0'], case['a1']) == abi
            ]
        return dict(schema='w24-caller-evidence-join/v1', receipt_sha256=digests,
                    caller_coverage=dict(kind='static only', parent_code_sha256=keys['parent'],
                                         child_code_sha256=keys['child'], worker_window_sha256=sha(window_bytes),
                                         identical_worker_window=True, **callers['parent']),
                    cold_coverage=dict(w23=cold_w23, w24=cold_w24, worker_callsite_counts=None,
                                       worker_public_edges_observed=False,
                                       basis='zero watched public-entry hits, not a worker instruction trace'),
                    standalone_coverage=standalone, selected_integrated_coverage=integrated,
                    worker_to_public_runtime_coverage=False, worker_executed_by_this_tool=False,
                    natural_selection_observed=False, physical=False)
    except (KeyError, TypeError, AttributeError, IndexError) as exc:
        raise EvidenceError(f'missing or malformed evidence: {exc}') from exc


def join(inputs):
    """Validate the actual checkpoint evidence and return a JSON-serializable report."""
    return _join(inputs, ANCHORS)


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--root', help='W24_ROOT (default: current directory)')
    cli.add_argument('--w24-here', help='W24_HERE (default: W24 catalogue directory)')
    cli.add_argument('--w23-here', help='W23_HERE (default: W23 catalogue directory)')
    cli.add_argument('--parent-code', help='W24_PARENT_CODE; raw code, not an ELF')
    cli.add_argument('--child-code', help='W24_CHILD_CODE; raw code, not an ELF')
    try:
        result = join(actual_inputs(**vars(cli.parse_args(argv))))
    except EvidenceError as exc:
        cli.exit(1, f'evidence rejected: {exc}\n')
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
