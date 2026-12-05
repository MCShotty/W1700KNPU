"""Check trusted W26 cold-builder receipts; never run the producer or open images.

Schemas come from pool_boot.inner(), pool_pair and loop_trace.LoopTrace
(s6, s7, s9), with child function bounds from LINKED.json (s15). The
expected write streams come from the native builder (s2), not the receipt.
"""

from hashlib import sha256
import json
import os
from pathlib import Path
from struct import Struct


class ReceiptError(ValueError):
    """Missing or inconsistent cold-builder evidence."""


_MAX_RECEIPT = 1024 * 1024
_SCOPE = 'two-loader-resets/normal-cold/pre-use-pool-initialization'
_ENTRY, _NATIVE_RET, _COLD_LINK = 0x84004E76, 0x84004F48, 0x84000170
_GETTER = 0x84005200
_CALLS = ((0x8A, 0x84004EC8), (0x12, 0x84004EEC), (0x1D, 0x84004F2A))
_READS = ((0x84004F0A, False), (0x84004F16, True))
# Halfword count, original SH PC, rejoin PC, and live ra at that rejoin.
_LOOPS = {
    'small': (0x4000, 0x84004ED2, 0x84004EDE, 0x84004ECA),
    'regular': (0x7000, 0x84004EF6, 0x84004F02, 0x84004EEE),
    'zero': (0x7000, 0x84004F1E, 0x84004F28, 0x84004F16),
}
_SETUP = (
    ('secondary-pop-selector', 0x1C), ('secondary-pop-companion', 0),
    ('secondary-put-selector', 0x1D), ('secondary-put-companion', 0),
    ('regular-pop-selector', 0x13), ('regular-pop-companion', 0),
    ('regular-put-selector', 0x14), ('regular-put-companion', 0),
)
_SH_RECORD, _HALFWORD = Struct('<IH'), Struct('<H')


def _need(ok, why):
    if not ok:
        raise ReceiptError(why)


def _field(obj, *keys):
    for i, key in enumerate(keys):
        _need(type(obj) is dict and key in obj,
              f'missing or malformed field {".".join(keys[:i + 1])}')
        obj = obj[key]
    return obj


def _expect(got, want, where):
    # JSON booleans and integers are not interchangeable (False != stored 0).
    if type(want) is list:
        _need(type(got) is list and len(got) == len(want),
              f'{where}: expected {len(want)} items')
        for i, item in enumerate(want):
            _expect(got[i], item, f'{where}[{i}]')
    else:
        _need(type(got) is type(want) and got == want, f'{where}: expected {want!r}')


def _u32(value):
    return type(value) is int and 0 <= value < 1 << 32


def _hex_digest(value, where):
    _need(type(value) is str and len(value) == 64 and
          all(c in '0123456789abcdef' for c in value), f'{where}: expected SHA-256')
    return value


def _unique_object(pairs):
    out = {}
    for key, value in pairs:
        _need(key not in out, 'duplicate JSON field')
        out[key] = value
    return out


def _not_json(_):
    raise ReceiptError('non-JSON number')


def _parse(blob, label):
    _need(type(blob) is bytes and 0 < len(blob) <= _MAX_RECEIPT,
          f'{label}: expected nonempty JSON bytes (at most {_MAX_RECEIPT})')
    try:
        value = json.loads(blob, object_pairs_hook=_unique_object, parse_constant=_not_json)
    except (ValueError, RecursionError) as exc:
        raise ReceiptError(f'{label}: invalid JSON') from exc
    _need(type(value) is dict, f'{label}: expected a JSON object')
    return value


def _span(row, where):
    pc, n = _field(row, 'pc'), _field(row, 'bytes')
    _need(_u32(pc) and _u32(n) and n > 0 and not (pc % 2 or n % 2) and
          pc + n <= 1 << 32, f'{where}: invalid instruction interval')
    return pc, pc + n


def _function(label):
    return 'w26_zero_fill' if label == 'zero' else 'w26_index_fill'


def _check_pair(boot, pair, linked, pair_hash):
    _expect(_field(boot, 'schema'), 'w26-pool-cold/v1', 'BOOT.schema')
    _expect(_field(boot, 'scope'), _SCOPE, 'BOOT.scope')
    for name in ('physical', 'forced_ready', 'observer_writes'):
        _expect(_field(boot, name), False, f'BOOT.{name}')
    for name, receipt in (('PAIR', pair), ('LINKED', linked)):
        _expect(_field(receipt, 'physical'), False, f'{name}.physical')
    _expect(_field(pair, 'production_selected'), False, 'PAIR.production_selected')
    _expect(_field(boot, 'pair'), pair_hash, 'BOOT.pair')
    _expect(_field(linked, 'pair'), pair_hash, 'LINKED.pair')
    build = _field(pair, 'build')
    _expect(_field(linked, 'elf'), _hex_digest(_field(build, 'elf'), 'PAIR.build.elf'), 'LINKED.elf')

    for side, field in (('parent', 'parent_code'), ('child', 'code')):
        code = _hex_digest(_field(build, field), f'PAIR.build.{field}')
        pre = _field(boot, 'cohorts', side, 'pre')
        _expect(_field(pre, 'code', 'sha256'), code, f'{side}.pre.code.sha256')
        runtime = _hex_digest(_field(pre, 'runtime_data', 'sha256'), f'{side}.pre.runtime_data.sha256')
        if side == 'child':
            candidate = _field(pair, 'loader', 'rows', 'candidate')
            _expect(_field(candidate, 'copied'), code, 'PAIR.loader.candidate.copied')
            _expect(runtime, _hex_digest(_field(candidate, 'runtime_data'), 'PAIR.loader.candidate.runtime_data'),
                    'child.pre.runtime_data.sha256')
        # The W26 loader's "parent" row is NOT the W25 return image. The
        # trusted producer checked that cohort via W25's candidate row (s6:105-109).

    sections = _field(build, 'sections')
    for k, (count, site, join, _) in _LOOPS.items():
        hook = _field(build, 'loops', k)
        for name, want in (('site', site), ('join', join), ('halfwords', count)):
            _expect(_field(hook, name), want, f'PAIR.build.loops.{k}.{name}')
        _need(_span(_field(sections, '.hook_' + k), k + ' hook') == (site, site + 4),
              f'{k}: wrong replacement width or PC')

    routes = _span(_field(sections, '.pool_routes'), '.pool_routes')
    text = _span(_field(sections, '.pool_text'), '.pool_text')
    _need(0x84059000 == routes[0] < routes[1] <= text[0] < text[1] <= 0x84059800,
          'PAIR: invalid linked section bounds')
    bounds = {}
    names = [('w26_' + k + '_route', routes) for k in _LOOPS]
    names += [('w26_index_fill', text), ('w26_zero_fill', text)]
    for name, (section_start, section_end) in names:
        start, end = _span(_field(linked, 'ghidra', name), 'LINKED.' + name)
        _need((start, end) == _span(_field(build, 'symbols', name), 'PAIR.' + name) and
              section_start <= start < end <= section_end,
              f'{name}: Ghidra bounds differ from PAIR or lie outside the linked section')
        bounds[name] = start, end
    ordered = sorted(bounds.values())
    _need(all(a[1] <= b[0] for a, b in zip(ordered, ordered[1:])), 'overlapping linked functions')
    return bounds


def _expected_streams():
    """Independent hashes of the ordered <IH records and <H memory bytes."""
    out = {}
    for label, (n, _, _, _) in _LOOPS.items():
        ordered, contents = sha256(), sha256()
        for i in range(n):
            value = 0 if label == 'zero' else i
            ordered.update(_SH_RECORD.pack(2 * i, value))
            contents.update(_HALFWORD.pack(value))
        out[label] = ordered.hexdigest(), contents.hexdigest()
    return out


def _timeline(streams):
    get_8a, get_12, get_1d = (['getter', selector, pc + 2] for selector, pc in _CALLS)

    def fill(label):
        return ['fill', label, _LOOPS[label][0], streams[label][0]]

    return [
        *(['store', name, 4, value] for name, value in _SETUP),
        get_8a, ['store', 'secondary-pointer', 4, '8a'], fill('small'),
        ['store', 'secondary-consumer', 2, 0], ['store', 'secondary-producer', 2, 0],
        get_12, ['store', 'regular-pointer', 4, '12'], fill('regular'),
        ['resident', *_READS[0]], ['wait', 100, _READS[1][0]], ['resident', *_READS[1]], fill('zero'),
        get_1d, ['store', 'last-pointer', 4, '1d'],
        ['store', 'regular-consumer', 2, 0], ['store', 'regular-producer', 2, 0],
    ]


def _check_cohort(initializer, side, public, timeline, streams, bounds):
    row = _field(initializer, side)
    for name, want in (
        ('public', public), ('rejoin_order', list(_LOOPS)), ('reinit_public_entries', 0),
        ('pointer_publications_match', True), ('wait_entries', 1),
        ('resident_reads', [list(read) for read in _READS]),
    ):
        _expect(_field(row, name), want, f'{side}.{name}')

    getters = _field(row, 'getters')
    _need(type(getters) is list and len(getters) == 3 and
          type(getters[0]) is list and len(getters[0]) == 3, f'{side}.getters: missing real call edges')
    sp = getters[0][2]
    _need(_u32(sp) and sp != 0 and sp % 16 == 0, f'{side}.getters: invalid frame SP')
    _expect(getters, [[selector, pc + 2, sp] for selector, pc in _CALLS], f'{side}.getters')

    seq = row.get('sequence')
    _need(type(seq) is list and len(seq) == len(timeline),
          f'{side}.sequence: need refreshed BOOT.json with {len(timeline)} expanded markers')
    _expect(seq, timeline, f'{side}.sequence')

    # s9 verifies width, address, value and order before updating the digest,
    # binds all stores to the right native/linked body, and checks at rejoin.
    loops, store_pcs = _field(row, 'loops'), {}
    _need(type(loops) is dict and set(loops) == set(_LOOPS), f'{side}.loops: wrong fill set')
    for k, (count, site, join, ra) in _LOOPS.items():
        loop = loops[k]
        ordered, contents = streams[k]
        for name, want in (
            ('halfwords', count), ('ordered', ordered), ('contents', contents),
            ('rejoin', join), ('ra', ra), ('sp', sp), ('all_registers_matched', True),
        ):
            _expect(_field(loop, name), want, f'{side}.{k}.{name}')
        pcs = _field(loop, 'store_pcs')
        if side == 'parent':
            _expect(pcs, [site], f'{side}.{k}.store_pcs')
        else:
            lo, hi = bounds[_function(k)]
            _need(type(pcs) is list and 1 <= len(pcs) <= min(count, (hi - lo) // 2) and
                  all(_u32(pc) and lo <= pc < hi and pc % 2 == 0 for pc in pcs) and
                  all(a < b for a, b in zip(pcs, pcs[1:])),
                  f'{side}.{k}.store_pcs: outside the Ghidra fill body or not a PC set')
        store_pcs[k] = pcs

    sources = _field(row, 'sources')
    if side == 'parent':
        _expect(sources, [], 'parent.sources')
        return store_pcs, {}
    _need(type(sources) is list and len(sources) == len(_LOOPS), 'child.sources: missing linked calls')
    links = {}
    for (k, (count, _, _, _)), row in zip(_LOOPS.items(), sources):
        _expect(_field(row, 'loop'), k, f'child.sources.{k}.loop')
        _expect(_field(row, 'count'), count, f'child.sources.{k}.count')
        _expect(_field(row, 'entry'), bounds[_function(k)][0], f'child.sources.{k}.entry')
        link = _field(row, 'link')
        lo, hi = bounds['w26_' + k + '_route']
        _need(_u32(link) and link % 4 == 0 and lo <= link - 4 < link <= hi,
              f'child.sources.{k}.link: not a link from the matching 4-byte route call')
        links[k] = link
    return store_pcs, links


def verify_receipts(boot_bytes, pair_bytes, linked_bytes):
    """Check receipt bytes, returning only bounded normalized facts.

    Hashes bind the receipts to one build, not to a cryptographic signer.
    The caller supplies trusted producer outputs; the comparisons also work
    on explicitly synthetic receipts for unit tests.
    """
    boot = _parse(boot_bytes, 'BOOT.json')
    pair = _parse(pair_bytes, 'PAIR.json')
    linked = _parse(linked_bytes, 'LINKED.json')
    pair_hash = sha256(pair_bytes).hexdigest()
    bounds = _check_pair(boot, pair, linked, pair_hash)
    public = [['entry', 0, _ENTRY, _COLD_LINK], ['returned', 0, _COLD_LINK, 0]]
    streams = _expected_streams()
    timeline = _timeline(streams)
    initializer = _field(boot, 'initializer')
    parent, _ = _check_cohort(initializer, 'parent', public, timeline, streams, bounds)
    child, route_links = _check_cohort(initializer, 'child', public, timeline, streams, bounds)

    fixed, writes, fills = 0, 0, {}
    for marker in timeline:
        if marker[0] == 'store':
            fixed += 1
            writes += 1
        elif marker[0] == 'fill':
            _, k, count, ordered = marker
            symbol = _function(k)
            fills[k] = {
                'halfwords': count, 'width_bytes': 2, 'write_ordinals': [writes, writes + count - 1],
                'ordered_sha256': ordered, 'contents_sha256': streams[k][1],
                'rejoin_pc': _LOOPS[k][2], 'parent_store_pcs': parent[k], 'child_store_pcs': child[k],
                'child_function': symbol, 'child_function_range': list(bounds[symbol]),
                'child_route_range': list(bounds['w26_' + k + '_route']), 'child_route_link': route_links[k],
            }
            writes += count
    return {
        'schema': 'w26-init-actual/v1', 'scope': _SCOPE,
        'pair_sha256': pair_hash, 'boot_sha256': sha256(boot_bytes).hexdigest(),
        'public': public, 'static_native_ret_pc': _NATIVE_RET,
        'getters': [{'selector': selector, 'call_pc': pc, 'target_pc': _GETTER, 'link': pc + 2}
                    for selector, pc in _CALLS],
        'sequence_markers': len(timeline), 'fixed_stores': fixed,
        'setup_word_stores': len(_SETUP), 'pointer_word_stores': len(_CALLS),
        'cursor_halfword_stores': fixed - len(_SETUP) - len(_CALLS),
        'fill_stores': writes - fixed, 'observed_builder_writes': writes, 'fills': fills,
        'resident_reads': [list(read) for read in _READS], 'wait_entries': 1,
        'already_resident_fixture_observed': False,
        'limits': ['Trusted cold receipts only; no hardware execution or raw image checks.',
                   'Pointer equality and access width rely on producer checks; no all-data snapshot or canary attestation.'],
    }


def actual_inputs():
    """Read only BOOT.json, PAIR.json and LINKED.json from W26_HERE."""
    here = os.environ.get('W26_HERE')
    _need(bool(here), 'set W26_HERE to the W26 checkpoint with the trusted receipts')
    directory = Path(here)
    blobs = []
    for name in ('BOOT.json', 'PAIR.json', 'LINKED.json'):
        path = directory / name
        try:
            _need(path.is_file(), f'W26_HERE/{name}: expected a regular receipt file')
            with path.open('rb') as handle:
                blobs.append(handle.read(_MAX_RECEIPT + 1))
        except OSError as exc:
            raise ReceiptError(f'W26_HERE/{name}: could not read receipt') from exc
    return verify_receipts(*blobs)


if __name__ == '__main__':
    try:
        print(json.dumps(actual_inputs(), sort_keys=True, indent=2))
    except ReceiptError as error:
        raise SystemExit(str(error)) from error
