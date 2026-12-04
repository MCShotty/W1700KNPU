"""Read-only byte/route inventory for one pinned experimental CODE image."""
import argparse
from collections import defaultdict
from dataclasses import asdict, dataclass, replace
import json
import os
import sys

import ledger_evidence as ev
from ledger_evidence import Refusal, require


class Image:
    def __init__(self, blob):
        self.blob = blob
        self.digest = ev.sha(blob)
        self.end = ev.BASE + len(blob)

    def cut(self, lo, hi):
        require(ev.BASE <= lo < hi <= self.end, f'raw CODE range out of bounds: {lo:#x}..{hi:#x}')
        return self.blob[lo-ev.BASE:hi-ev.BASE]

    def u(self, addr, width):
        require(addr % 2 == 0, f'unaligned instruction at {addr:#x}')
        return int.from_bytes(self.cut(addr, addr+width), 'little')


@dataclass(frozen=True)
class Span:
    name: str
    lo: int
    hi: int
    category: str
    scope: str
    observation: str
    ref: str


@dataclass(frozen=True)
class Transfer:
    site: int
    width: int
    form: str
    target: int
    rd: int

    @property
    def link_pc(self):
        return self.site + self.width if self.rd != 0 else None


def disjoint(ranges, base=ev.BASE, end=1 << 32):
    ranges = sorted(ranges)
    last = base
    for lo, hi in ranges:
        require(base <= lo < hi <= end, f'invalid half-open interval {lo:#x}..{hi:#x}')
        require(lo >= last, f'overlap at {lo:#x} (previous end {last:#x})')
        last = hi
    return ranges


def sext(value, bits):
    return (value ^ (1 << (bits-1))) - (1 << (bits-1))


def starts(image, lo, hi, new_text=False):
    image.cut(lo, hi)
    out = set()
    pc = lo
    while pc < hi:
        out.add(pc)
        h = image.u(pc, 2)
        require(h & 31 != 31, f'not a 16/32-bit instruction at {pc:#x}')
        if new_text:
            require(h != 0, f'blank/illegal halfword at {pc:#x}')
        pc += 4 if h & 3 == 3 else 2
    require(pc == hi, f'partial instruction at window end {hi:#x}')
    return out


def direct(image, pc):
    h = image.u(pc, 2)
    if h & 3 == 1 and h >> 13 in (1, 5):
        imm = ((h >> 12 & 1) << 11 | (h >> 11 & 1) << 4 | (h >> 9 & 3) << 8 |
               (h >> 8 & 1) << 10 | (h >> 7 & 1) << 6 | (h >> 6 & 1) << 7 |
               (h >> 3 & 7) << 1 | (h >> 2 & 1) << 5)
        rd = int(h >> 13 == 1)
        return Transfer(pc, 2, 'c.jal' if rd else 'c.j', (pc+sext(imm, 12)) & 0xffffffff, rd)
    w = image.u(pc, 4)
    require(w & 0x7f == 0x6f, f'not a JAL/c.JAL/c.J at route {pc:#x}')
    imm = (w >> 31) << 20 | (w >> 21 & 0x3ff) << 1 | (w >> 20 & 1) << 11 | (w >> 12 & 0xff) << 12
    return Transfer(pc, 4, 'jal', (pc+sext(imm, 21)) & 0xffffffff, w >> 7 & 31)


def exact_direct(image, pc, target, link, form='jal'):
    t = direct(image, pc)
    require((t.form, t.target, t.rd, t.link_pc) == (form, target, 1, link),
            f'incorrect target, link, or instruction form at {pc:#x}')
    return t


def auipc_jalr(image, first, last):
    a, b = image.u(first, 4), image.u(last, 4)
    reg = a >> 7 & 31
    require(last == first+4 and a & 0x7f == 0x17 and b & 0x707f == 0x67 and
            reg != 0 and reg == (b >> 15 & 31), f'incorrect AUIPC/JALR route at {last:#x}')
    target = (first + sext(a & 0xfffff000, 32) + sext(b >> 20, 12)) & 0xfffffffe
    return Transfer(last, 4, 'jalr', target, b >> 7 & 31)


def c_jalr_register(image, site):
    h = image.u(site, 2)
    reg = h >> 7 & 31
    require(h & 0xf07f == 0x9002 and reg != 0, f'not a compressed link at {site:#x}')
    return reg


def route(name, transfer, observation, **support):
    return {'id': name, **asdict(transfer), 'link_pc': transfer.link_pc,
            'observation': observation, 'exclusive_bytes': 0, **support}


def diff_only(parent, child, allowed):
    """Compare the entire CODE image; no digest of a caller-supplied subset can replace this."""
    require(child.end == parent.end, 'child CODE length changed')
    offset = 0
    changed = 0
    for lo, hi in disjoint(allowed, end=parent.end):
        a, b = lo-ev.BASE, hi-ev.BASE
        require(child.blob[offset:a] == parent.blob[offset:a], f'unexpected edit before {lo:#x}')
        count = sum(x != y for x, y in zip(child.blob[a:b], parent.blob[a:b]))
        require(count != 0, f'declared edit not present at {lo:#x}')
        changed += count
        offset = b
    require(child.blob[offset:] == parent.blob[offset:], 'unexpected edit after declared ranges')
    return changed


def baseline(parent, observed, w20=None):
    require(parent.digest == ev.W22 and parent.end == ev.BASE+ev.SIZE, 'not the exact W22 flat CODE')
    for name, (lo, hi, digest) in observed['equal_windows'].items():
        require(ev.sha(parent.cut(lo, hi)) == digest, f'W22 raw disagrees with s9 equal window {name}')
    require(ev.sha(parent.cut(ev.POP_LINKED, ev.POP_LINKED_END)) == observed['w22_body_sha256'],
            'W22 linked pop body disagrees with s8')
    section_checks = {}
    for name, (lo, hi) in ev.SECTIONS.items():
        digest = observed['w20_sections'][name]['sha256']
        now = ev.sha(parent.cut(lo, hi))
        # W22 changes .rx_startup at the materializer. Elsewhere these W20 hashes
        # can be checked directly on W22 without another image.
        if name != '.rx_startup':
            require(now == digest, f'W20 retained section mismatch: {name}')
        if w20 is not None:
            require(ev.sha(w20.cut(lo, hi)) == digest, f'W20 raw section mismatch: {name}')
        section_checks[name] = {'lo': lo, 'hi': hi, 's10_w20_sha256': digest, 'w22_sha256': now,
                                'w20_hash_checked': w20 is not None or name != '.rx_startup'}
    if w20 is not None:
        require(w20.digest == ev.W20, 'not the exact W20 flat CODE')
        diff_only(w20, parent, [(ev.START_SITE, ev.START_SITE+4), (ev.POP_LINKED, ev.POP_LINKED_END)])
        require(w20.u(ev.START_SITE, 4) & 0x707f == 0x13, 'W20 materializer not ADDI')

    spans, boundaries = [], set()
    for name, lo, hi, ref in ev.SERVICE:
        note = {'runtime.original_pop': 's9 isolated original pop return at 0x84009e78',
                'runtime.host_rx': 's9 modeled standalone cases; no released worker observed',
                'runtime.handoff': 's9 boundary is entry only'}.get(name, 'static window, not boot execution')
        spans.append(Span(name, lo, hi, 'original_raw', 'service', note, ref))
        boundaries |= starts(parent, lo, hi)
    for pc in (0x8400e8e8, 0x84009f12, 0x8400f45e, 0x8400f1ca, 0x8400f1d2, 0x8400f1e8):
        require(pc in boundaries and parent.u(pc, 2) == 0x8082, f'incorrect static RET at {pc:#x}')
    edges = []
    for name, site, target, ret, form, note in ev.NATIVE_EDGES:
        require(site in boundaries, f'not an instruction boundary: {site:#x}')
        edges.append(route(name, exact_direct(parent, site, target, ret, form), note))
    for _, pc, _, _ in ev.UNBOUNDED:
        parent.cut(pc, pc+2)  # address exists, without assigning a body extent

    for name, (lo, hi) in ev.INHERITED.items():
        if name == 'public.detour':
            cls, note = 'selected_detour', 'selected entry jump; bridge rejoins the protected gate call'
        elif name.startswith(('leaf.', 'island.')):
            cls, note = 'linked_replacement', 'linked cold component (bridge is glue), not service coverage'
        else:
            cls = 'original_raw'
            note = {'public.bypassed': 'not on selected cold path',
                    'public.continuation': 'closed; no gate return or worker release observed',
                    'public.gate_call': 'retained selected gate binding; ingress observed',
                    'public.prologue': 'public entry observed'}[name]
        spans.append(Span('cold.'+name, lo, hi, cls, 'cold_context', note, 's11:78-309; s12:250-269'))
    for name, (lo, count) in ev.SYMBOLS.items():
        hi = lo+count
        common = ('cold_context', 's12 modeled cold call and return; not dynamic byte coverage', 's10:89-162; s12:456-525')
        if lo <= ev.START_SITE < hi:
            spans.extend([Span('cold.'+name+'.before', lo, ev.START_SITE, 'linked_replacement', *common),
                          Span('cold.source_pop_materializer', ev.START_SITE, ev.START_SITE+4, 'selected_detour',
                               'cold_context', 'changes the cold startup target only', 's8:3-41; s9:138-193'),
                          Span('cold.'+name+'.after', ev.START_SITE+4, hi, 'linked_replacement', *common)])
        else:
            spans.append(Span('cold.'+name, lo, hi, 'linked_replacement', *common))
    spans.append(Span('cold.linked_pop', ev.POP_LINKED, ev.POP_LINKED_END, 'linked_replacement', 'cold_context',
                      's12 modeled cold call, entry and return; no hardware grant', 's8:3-41; s12:5-68'))
    det = direct(parent, ev.DETOUR)
    require((det.form, det.target) == ('jal', ev.BRIDGE) and det.rd in (0, 1), 'incorrect public detour')
    edges.append(route('public-detour', det, 'static selected detour; s11 ingress and rejoin, not return to bypass',
                       rejoin=ev.GATE_CALL))
    edges.append(route('gate-call', exact_direct(parent, ev.GATE_CALL, ev.GATE, ev.GATE_RA),
                       's12 modeled gate entry with link; gate return/continuation not observed'))
    for first, site, target, rd in ev.W20_EDGES:
        t = auipc_jalr(parent, first, site)
        require((t.target, t.rd) == (target, rd), f'incorrect W20 linked route at {site:#x}')
        extra = {'inherited_ra': 0x84055626} if rd == 0 else {}
        edges.append(route(f'w20-call-{site:08x}', t, 's12 cold source call; tail has no fresh link' if rd == 0 else
                           's12 cold source call/link', auipc=first, **extra))
    w = parent.u(ev.START_SITE, 4)
    require(w & 0x7f == 0x37 and w >> 7 & 31 and w & 0xfffff000 == ev.POP_LINKED,
            'incorrect W22 startup LUI materializer')
    reg = c_jalr_register(parent, ev.START_CALL)
    # This is a receipt-backed indirect target: do not extend the direct-JAL
    # decoder into a claim of general register-flow analysis.
    edges.append(route('startup-pop', Transfer(ev.START_CALL, 2, 'c.jalr', ev.POP_LINKED, 1),
                       's9 binding plus s12 cold entry and return; unchanged compressed call',
                       target_evidence='s9 layout and s12 matched cold observer', materializer=ev.START_SITE,
                       materializer_rd=w >> 7 & 31, jalr_rs1=reg, w20_target=ev.POP))
    return spans, edges, section_checks


def render(image, spans, edges):
    disjoint(((s.lo, s.hi) for s in spans), end=image.end)
    require(len({s.name for s in spans}) == len(spans), 'duplicate byte row name')
    require(len({e['site'] for e in edges}) == len(edges), 'repeated callsite in edge table')
    require(len({e['id'] for e in edges}) == len(edges), 'duplicate edge id')
    rows, counts = [], defaultdict(lambda: defaultdict(int))
    for s in sorted(spans, key=lambda r: r.lo):
        size = s.hi-s.lo
        rows.append({**asdict(s), 'exclusive_bytes': size, 'sha256': ev.sha(image.cut(s.lo, s.hi))})
        counts[s.scope][s.category] += size
    bound_edges = []
    for edge in sorted(edges, key=lambda e: e['site']):
        site = edge['site']
        owner = [s.name for s in spans if s.lo <= site and site+edge['width'] <= s.hi]
        require(len(owner) == 1, f'not exactly one owner for route at {site:#x}')
        bound_edges.append({**edge, 'counted_in': owner[0]})
    return {'code_sha256': image.digest, 'rows': rows, 'edges': bound_edges,
            'class_bytes_by_scope': {k: dict(v) for k, v in counts.items()},
            'total_by_scope': {k: sum(v.values()) for k, v in counts.items()},
            'measured_union_bytes': sum(r['exclusive_bytes'] for r in rows)}


PROFILES = {'publisher': ('publisher',), 'handoff': ('handoff',), 'publisher+handoff': ('publisher', 'handoff')}
CPU_CHECKS = {'publisher': 'both-publisher-sites', 'handoff': 'available-handoff-slots'}


def keys(doc, fields, label):
    require(isinstance(doc, dict) and set(doc) == set(fields.split()), f'bad fields for {label}')


def blank(image, window):
    data = image.cut(*window)
    return data == b'\0'*len(data) or data == b'\xff'*len(data)


def child_overlay(parent, image, production, spans, edges, manifest, qualification, reserved=ev.RESERVED):
    """Pure validator. CLI supplies the independently pinned inputs; never writes a CODE image."""
    keys(manifest, 'schema parent_code child_code profile bodies routes', 'child manifest')
    require(manifest['schema'] == 'core2-service-child/v1' and
            (manifest['parent_code'], manifest['child_code']) == (parent.digest, image.digest), 'child lineage')
    profile = manifest['profile']
    require(isinstance(profile, str) and profile in PROFILES, 'unknown child profile')
    roles = PROFILES[profile]
    require(production is not None, 'supply pinned W23_TX7 for child window comparison')
    require(isinstance(manifest['bodies'], list), 'expected manifest bodies array')
    body = {}
    for item in manifest['bodies']:
        keys(item, 'role lo hi entry sha256', 'child body')
        role = item['role']
        require(isinstance(role, str) and role in roles and role not in body, 'unexpected/duplicate child body role')
        lo, hi, entry = (item[k] for k in ('lo', 'hi', 'entry'))
        require(all(type(a) is int and a % 2 == 0 for a in (lo, hi, entry)) and entry == lo,
                'body entry must be its aligned start')
        require(is_pin := ev.is_pin(item['sha256']), 'invalid body SHA-256')
        body[role] = item
    require(set(body) == set(roles), 'profile does not match declared bodies')
    body_ranges = [(b['lo'], b['hi']) for b in body.values()]
    disjoint([*body_ranges, *((s.lo, s.hi) for s in spans), *reserved], end=parent.end)
    for role, item in body.items():
        window = ev.WINDOWS[role]
        lo, hi = item['lo'], item['hi']
        require(window[0] <= lo < hi <= window[1], f'{role} outside its allowed window')
        require(blank(parent, window) and blank(production, window), f'{role} window not blank in pinned inputs')
        require(ev.sha(image.cut(lo, hi)) == item['sha256'], f'{role} raw body hash mismatch')
        starts(image, lo, hi, new_text=True)

    keys(qualification, 'schema scope physical production_selected parent_code child_code roles', 'qualification')
    require(qualification['schema'] == 'core2-service-cpu-qualification/v1' and
            qualification['scope'] == 'isolated-ordinary-cpu' and qualification['physical'] is False and
            qualification['production_selected'] is False and
            (qualification['parent_code'], qualification['child_code']) == (parent.digest, image.digest),
            'qualification does not bind these offline images')
    require(isinstance(qualification['roles'], list), 'expected qualification roles array')
    qualified = set()
    for item in qualification['roles']:
        keys(item, 'role body_sha256 result checks trace_sha256', 'role qualification')
        role, checks = item['role'], item['checks']
        require(isinstance(role, str) and role in body and role not in qualified, 'wrong/duplicate qualified role')
        require(item['body_sha256'] == body[role]['sha256'] and item['result'] == 'pass' and
                ev.is_pin(item['trace_sha256']), f'{role}: qualification body/result')
        required = {'band0', 'band1', 'abi-and-links', 'ordinary-only', CPU_CHECKS[role]}
        require(isinstance(checks, list) and all(isinstance(c, str) for c in checks) and
                len(checks) == len(required) and set(checks) == required, f'{role}: incomplete qualification scope')
        qualified.add(role)
    require(qualified == set(roles), 'missing qualification')

    expected = {site: (role, old, pc) for role in roles for site, old, pc in ev.ROUTES[role]}
    require(isinstance(manifest['routes'], list), 'expected manifest routes array')
    declared = {}
    for item in manifest['routes']:
        keys(item, 'site target return_pc', 'child route')
        site, target, ret = (item[k] for k in ('site', 'target', 'return_pc'))
        require(all(type(a) is int for a in (site, target, ret)), 'route addresses must be integers')
        require(site in expected and site not in declared, 'out-of-profile or repeated child callsite')
        role, old, true_ret = expected[site]
        require((target, ret) == (body[role]['entry'], true_ret), f'incorrect declared route at {site:#x}')
        exact_direct(parent, site, old, true_ret)
        declared[site] = exact_direct(image, site, target, true_ret)
    require(set(declared) == set(expected), 'missing child callsite')
    sites = sorted(declared)
    require({e['site'] for e in edges if e['site'] in declared} == set(sites), 'child route not in parent edge ledger')
    changed = diff_only(parent, image, [*body_ranges, *((pc, pc+4) for pc in sites)])

    result = []
    unwitnessed = 'no raw child execution recorded; see parent evidence separately'
    for s in spans:
        s = replace(s, observation=unwitnessed)
        if s.name != 'runtime.host_rx':
            result.append(s)
            continue
        require(all(s.lo <= pc < pc+4 <= s.hi for pc in sites), 'patch is outside owned host-RX caller bytes')
        lo = s.lo
        for pc in sites:
            if lo < pc:
                result.append(replace(s, lo=lo, hi=pc, name=f'{s.name}.{lo:08x}'))
            result.append(Span(f'child.detour.{pc:08x}', pc, pc+4, 'selected_detour', 'service',
                               unwitnessed, 's1 allowlist; raw child JAL'))
            lo = pc+4
        if lo < s.hi:
            result.append(replace(s, lo=lo, name=f'{s.name}.{lo:08x}'))
    require(sum(s.hi-s.lo for s in result if s.name.startswith('child.detour.')) == 4*len(sites),
            'child detour did not replace caller-owned bytes')
    for role, item in body.items():
        result.append(Span(f'child.{role}', item['lo'], item['hi'], 'linked_replacement', 'service',
                           'statically selected; separately supplied isolated qualification, not replayed',
                           's1 allowlist; pinned child manifest and qualification'))
    next_edges = []
    for e in edges:
        pc = e['site']
        if pc in declared:
            next_edges.append(route(e['id'], declared[pc], unwitnessed, w22_original_target=e['target']))
        else:
            next_edges.append({**e, 'observation': unwitnessed})
    return {**render(image, result, next_edges), 'profile': profile, 'changed_bytes_from_w22': changed,
            'qualification_scope': 'supplied isolated CPU record, not replayed; static route is not execution evidence'}


def env_image(name, digest, required=False):
    path = os.environ.get(name)
    if path is None and not required:
        return None
    require(path, f'{name} must name a host-provided local CODE file')
    return Image(ev.pinned(path, digest))


def make_report(args):
    parent = env_image('W23_PARENT', ev.W22, True)
    production, retail = env_image('W23_TX7', ev.TX7), env_image('W23_RETAIL', ev.RETAIL)
    w20 = Image(ev.pinned(args.w20_code, ev.W20)) if args.w20_code else None
    docs, files = ev.load_receipts(args.root)
    observed = ev.check_receipts(docs)
    spans, edges, sections = baseline(parent, observed, w20)
    w22 = render(parent, spans, edges)
    require(w22['total_by_scope'] == {'service': 3044, 'cold_context': 1844} and
            w22['class_bytes_by_scope']['service'] == {'original_raw': 3044}, 'baseline byte accounting changed')
    comparator = {}
    for label, image in (('production', production), ('retail', retail)):
        if image is not None:
            comparator[label] = {'code_sha256': image.digest, 'service_window_equality': {
                name: image.cut(lo, hi) == parent.cut(lo, hi) for name, lo, hi, _ in ev.SERVICE}}
    isolated = [{'name': name, 'category': 'isolated_candidate', 'address_space': 'test-only', 'lo': lo, 'hi': hi,
                 'exclusive_bytes': 0, 'ref': 's11 isolated_equivalence'} for name, lo, hi in observed['isolated']]
    disjoint([(r['lo'], r['hi']) for r in isolated], base=0x85000000)
    isolated.append({'name': 'w20.anchor_c_reference', 'category': 'isolated_candidate', 'bounds': None,
                     'exclusive_bytes': 0, 'ref': 's10:3-4; reference only, not linked C anchors'})
    for role, window in ev.WINDOWS.items():
        isolated.append({'name': f'w23.{role}', 'category': 'isolated_candidate', 'bounds': None,
                         'placement_window': window, 'exclusive_bytes': 0, 'ref': 's1; no such selection in W22'})
    answer = {
        'schema': 'core2-service-ledger/v1', 'addresses': 'unsigned integers; lo inclusive, hi exclusive',
        'code_base': ev.BASE, 'physical': False, 'production_selected': False, 'fully_reconstructed': False,
        'scope': 'bounded CODE inventory with separate cold and standalone runtime receipts; no dynamic byte coverage',
        'receipts': files, 'w20_code_sha256': ev.W20, 'w20_raw_transition_checked': w20 is not None,
        'w20_section_checks': sections, 'comparisons': comparator, 'w22': w22,
        'unmeasured_entry_points': [{'name': n, 'entry': pc, 'bounds': None, 'category': 'original_raw',
                                     'exclusive_bytes': 0, 'ref': ref, 'observation': note}
                                    for n, pc, ref, note in ev.UNBOUNDED],
        'noncredited_candidates': isolated, 'noncredited_reservations': ev.RESERVED,
        'cold_receipts': observed['w20_w22_cold'], 'runtime_receipt_w22_only': observed['w22_isolated_runtime'],
        'limits': ['no released core-2 worker in the cold receipt', 'receipt replay is not performed',
                   'modeled store/CPU return is not device indication, final engine retirement, or Linux RX'],
    }
    child_args = (args.child_code, args.child_code_sha256, args.child_manifest, args.child_manifest_sha256,
                  args.qualification, args.qualification_sha256)
    if any(x is not None for x in child_args):
        require(all(child_args), 'all six child input paths/pins are required together')
        child = Image(ev.pinned(args.child_code, args.child_code_sha256))
        manifest = ev.parse_json(ev.pinned(args.child_manifest, args.child_manifest_sha256))
        qual = ev.parse_json(ev.pinned(args.qualification, args.qualification_sha256))
        answer['optional_child'] = child_overlay(parent, child, production, spans, edges, manifest, qual)
        answer['optional_child']['input_sha256'] = {'code': child.digest, 'manifest': args.child_manifest_sha256,
                                                  'qualification': args.qualification_sha256}
    return answer


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', default='.', help='repo root containing the catalogue receipt files')
    for arg in ('w20-code', 'child-code', 'child-code-sha256', 'child-manifest', 'child-manifest-sha256',
                'qualification', 'qualification-sha256'):
        parser.add_argument('--'+arg)
    args = parser.parse_args(argv)
    try:
        report = make_report(args)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
        print(f'ledger refused: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
