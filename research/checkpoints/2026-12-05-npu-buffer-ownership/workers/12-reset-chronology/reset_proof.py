"""Independent, offline reader of the published W20 and W22 JSON receipts.

The expected pop digest is a semantic reference, not a reconstructed trace.
This module does not import either observer or read/execute firmware images.
"""
import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import sys


class Refused(ValueError):
    """A missing, malformed or non-matching receipt."""


def _sha(blob):
    return sha256(blob).hexdigest()


def _compact(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def _object(blob, label):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f'duplicate key {key!r}')
            result[key] = value
        return result

    def nonfinite(word):
        raise ValueError(f'not JSON: {word}')

    try:
        result = json.loads(blob.decode('utf-8'), object_pairs_hook=unique,
                            parse_constant=nonfinite)
    except (ValueError, RecursionError) as exc:
        raise Refused(f'{label}: {exc}') from exc
    if type(result) is not dict:
        raise Refused(f'{label}: expected JSON object')
    return result


def _read(path):
    try:
        return Path(path).read_bytes()
    except OSError as exc:
        raise Refused(f'{path}: {exc}') from exc


@dataclass(frozen=True)
class Bundle:
    boot: bytes
    pair: bytes

    @classmethod
    def read(cls, directory):
        root = Path(directory)
        return cls(_read(root / 'BOOT.json'), _read(root / 'PAIR.json'))


def _field(obj, key, path):
    if type(obj) is not dict or key not in obj:
        raise Refused(f'{path}.{key}: missing field or non-object container')
    return obj[key]


def _same(got, want, path):
    # In Python True == 1 and 1.0 == 1; neither is valid for an RV32 count/word.
    if type(got) is not type(want):
        raise Refused(f'{path}: expected {type(want).__name__}, got {type(got).__name__}')
    if type(want) is dict:
        if got.keys() != want.keys():
            raise Refused(f'{path}: missing {sorted(want.keys() - got.keys())}; '
                          f'unexpected {sorted(got.keys() - want.keys())}')
        _fields(got, want, path)
    elif type(want) is list:
        if len(got) != len(want):
            raise Refused(f'{path}: expected {len(want)} records, got {len(got)}')
        for i, (a, b) in enumerate(zip(got, want)):
            _same(a, b, f'{path}[{i}]')
    elif got != want:
        raise Refused(f'{path}: expected {want!r}, got {got!r}')


def _fields(got, expected, path):
    for key, value in expected.items():
        _same(_field(got, key, path), value, f'{path}.{key}')


# Snapshot identities (s1/s2/s3 and s7/s8). CODE, raw DATA, loaded DATA,
# ELF and new body are distinct pins, not interchangeable receipt labels.
W20_CODE = '9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e'
W20_DATA = '8544957cbfb079b4e904a2dcfe7344cdf7f99b9fee62f0e817751752bf21adce'
W20_RUNTIME = '0c631a0e0fd7e348c67438cb6a9b48904cd559f4615eec1a6087321bced062d8'
W20_ELF = '6a511447a4e549637dd60d74647c7d9067020f0e723692ca7b5902b8aa2a7e4a'
W20_BOOT_SHA = 'c7a00b5adc5500a5996af9d097dfccf6bd1cae1e5ed9e77a2be5a558bfb37301'
W20_PAIR_SHA = '4dc9b2b9cc24e9d6e35dd2e0f511049621ce7df03281b5c4e58cddb56ddf0cc9'
W22_CODE = 'e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54'
W22_DATA = '136cc1902a30ada20774778e4c531d61b9e9e6c33ab117f4ef15545da9232325'
W22_RUNTIME = 'f2cd5a706a13867937d6b8b30f83f1c355b78cba562fe8338bf7ba6b6ccef06e'
W22_ELF = '0fb3a4144f98008a981c4b6b31e4d3751a63494c0badb812c6e251983bfca85d'
W22_BODY = 'c204ef9345e3593a2e0f1599274c2ca2213b23f71c4c6e3dce8e3decbce4fbf2'
W22_ROUTE = '7ff83a7821ff403e74c2b9caa8f06de1f9a5cc454b37e0425f37608cb478af86'
W22_PAIR_SHA = '21c919a4d1e60e1b8762c670875f88db784d1f3ed41cad29a9942625385253ae'
SOURCE_LOCK = 'fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105'
TX7_CODE = '3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b'
TX7_DATA = '0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf'
TX7_RUNTIME = '63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6'
SITE, CALL, LINK = 0x84055bf2, 0x84055c32, 0x84055c34
OLD_POP, NEW_POP = 0x84004c16, 0x84057000
N = 2048
NORMALIZED_SHA = '70ecf9bb93b688f5cc3aee1d3391b340b90f8d0a9bd4d170c26facb85d94a632'
SYNTHETIC_SCHEMA = 'w22-reset-fixture/synthetic-v2'
# Deliberately not observed image hashes. These are hashes of fixture labels.
SYNTHETIC_CODE = _sha(b'w22 synthetic CODE label only/v2')
SYNTHETIC_RUNTIME = _sha(b'w22 synthetic runtime DATA label only/v2')


def _pre(code, runtime):
    return dict(code=dict(base=0x84000000, bytes=1099244, sha256=code),
                runtime_data=dict(base=1049624576, bytes=25728, sha256=runtime))


def _loaded(code, data, runtime):
    return dict(code=code, data=data, copied=code, runtime_data=runtime,
                checked_pair=True, copies=2, exposed=True, io_reads=19,
                io_writes=14, module_pins=1, published=True, random_calls=1,
                requests=2, result=0)


NO_LOAD = dict(checked_pair=False, copies=0, exposed=False, io_reads=0,
               io_writes=0, module_pins=0, published=False, random_calls=0,
               requests=2, result=-22)


def _loader(pair, path, code, data, runtime):
    loader = _field(pair, 'loader', path)
    where = path + '.loader'
    _fields(loader, dict(
        binary='eb9044d145371fdc39b5e1d04ae9044a5052d50441028453b2453f66ec832878',
        kernel_source='44a71bbe0bbcc6cd5fbb2c412ef746f53a5475a95b8ab789060045ec425b6f66',
        production_selected=False), where)
    rows = _field(loader, 'rows', where)
    where += '.rows'
    _fields(rows, dict(candidate=_loaded(code, data, runtime),
                       repeated=_loaded(code, data, runtime),
                       parent=_loaded(TX7_CODE, TX7_DATA, TX7_RUNTIME)), where)
    for name in ('corrupt-data-payload', 'mixed-code', 'mixed-data'):
        _fields(_field(rows, name, where), NO_LOAD, f'{where}.{name}')


# s2/s3: six roles, seven ordered entries (two distinct real lookup links).
SYMBOLS = dict(w19_memfill=(2214944082, 102), w19_b928=(2214639912, 38),
               w19_baae=(2214640302, 40), w19_ring_lookup=(2214943974, 108),
               w19_id_ring_init=(2214943488, 70), w19_rx_setup_9fc8=(2214943558, 416))


def _calls():
    return [dict(role=role, pc=SYMBOLS[symbol][0], args=args, ra=ra, sp=sp, returned=a0)
            for role, symbol, args, ra, sp, a0 in (
                ('fill', 'w19_memfill', [1049100288, 0, 262144], 2214942246, 2214731184, 1049100288),
                ('anchors', 'w19_b928', [], 2214942938, 2214731168, 0),
                ('strided', 'w19_baae', [], 2214942978, 2214731168, 2215018496),
                ('lookup', 'w19_ring_lookup', [1048670240, 1, 3], 2214942278, 2214731184, 1048694848),
                ('lookup', 'w19_ring_lookup', [1048670240, 1, 4], 2214942330, 2214731184, 1048825952),
                ('ids', 'w19_id_ring_init', [], 2214942374, 2214731184, 1049287792),
                ('rx', 'w19_rx_setup_9fc8', [], 2214942390, 2214731184, 0))]


def _build_calls():
    # The fill bridge is a tail (link=0), not a new caller return address.
    return [dict(auipc=at, jalr=at + 4, link=link, new=SYMBOLS[symbol][0],
                 old=old, section=section, symbol=symbol)
            for at, link, symbol, old, section in (
                (2214942270, 1, 'w19_ring_lookup', 2214656690, '.cold_prefix'),
                (2214942322, 1, 'w19_ring_lookup', 2214656690, '.cold_prefix'),
                (2214942366, 1, 'w19_id_ring_init', 2214634428, '.cold_prefix'),
                (2214942382, 1, 'w19_rx_setup_9fc8', 2214633416, '.cold_prefix'),
                (2214942768, 0, 'w19_memfill', 2214658986, '.cold_leaf'),
                (2214942930, 1, 'w19_b928', 2214639912, '.cold_leaf'),
                (2214942970, 1, 'w19_baae', 2214640302, '.cold_leaf'))]


def _getters():
    items = []
    for ident, owner, ra, sp, returned, checked in (
            (1, 'anchors', 0x8400b932, 2214731152, 1048670240, True),
            (11, None, 2214634358, 2214731152, 1048973408, True),
            (25, 'strided', 0x8400bab8, 2214731152, 2214985728, True),
            (265, None, 2214942990, 2214731168, 1049347184, False),
            (262, 'ids', 2214943512, 2214731168, 1049271408, False),
            (385, None, 2214943038, 2214731168, 1049100288, False),
            (386, 'rx', 2214943634, 2214731104, 1049169920, False)):
        tail = (dict(route='checked', pc=2214913216, a0=ident, caller_arg=ra) if checked
                else dict(route='fallback', pc=0x84005204, a0=ident))
        items.append(dict(id=ident, owner=owner, ra=ra, sp=sp, returned=returned,
                          decisions=[dict(route='dispatch', pc=2214914564, a0=ident), tail]))
    return items


def _startup():
    # s5 binds the ordered ID digest to little-endian u32 returns. The descriptor
    # chronology and whole-L2 bytes are not available: check their distinct pins.
    return dict(
        owner='startup', physical=False, observer_writes=False,
        pre=_pre(W20_CODE, W20_RUNTIME),
        clear_words=65536, ids_constructed=8192, pops=N,
        popped_ids_sha256=_sha(struct.pack('<2048I', *range(N))),
        descriptor_event_count=8192,
        descriptor_events_sha256='9477b5f7c46bb12bab59103ebc0d88f10748e583a55657bea52dfef5e2935c4b',
        events='632537db6d9a9530274626b4f69efdc7593fa16a04cb5cc8c4f72d9598dcba43',
        footprint=dict(
            allocation_failures=0, id_table=dict(bytes=16384, entries=8192, start='0x3e8a9c70'),
            l2_sha256='76717ae9c218b9c0624320319f811670abe6e3961c3ee8021383fe5c384c6757',
            native_tx_count_register='0x400', register_seed='0x0',
            rx_descriptors=dict(entries=2048, start='0x3e880000', stride=32),
            tx_descriptors=dict(entries_per_ring=1024, rings=2, start='0x3e891000', stride=32),
            tx_packet_pointers=dict(backing_packet_memory_accessed=False, first='0x8cc00000',
                                    last_end='0x8d000000', reservation_end='0x90c00000', valid_entries=2048),
            whole_l2_compared_bytes=262144),
        publication=[[1024, 0x1fb50908, 4, 1023], [1024, 0x1fb5090c, 4, 0],
                     [2048, 0x1fb50918, 4, 1023], [2048, 0x1fb5091c, 4, 0]],
        closed_samples=[dict(admission=0, parked=[1] * 8) for _ in range(5)],
        post_clear=dict(resume=2214942776, stop=2214942776),
        coordinator=dict(discovered=True, hart=0,
                         identity_sha256='63c29b9a12a4f16ab589f71220e622a1395c3830109177f19b025b29dda4ceba',
                         plan_sha256='051e7669bf75a33ea870d5b769296409e032a30b4ee3673ed6a3bf2675e2364f',
                         queried=True, reset_pc='0x8400420a', version_after_discover=1111),
        source_calls=_calls(), getters=_getters(),
        stats=[dict(label='mode', pc=0x8400a364, ra=2214942948, a0=2)],
        gate=[dict(label='public', pc=0x8400e330, ra=2214592884, sp=2214731216),
              dict(label='gate_call', pc=0x8400e37a, ra=2214942212, sp=2214731200),
              dict(label='gate', pc=0x84047000, ra=0x8400e37e, sp=2214731200)])


def verify_w20(bundle):
    """Return the checked experimental startup view, never the 'prior'/TX7 view."""
    pair = _object(bundle.pair, 'W20.PAIR')
    boot = _object(bundle.boot, 'W20.BOOT')
    _fields(pair, dict(physical=False, production_selected=False), 'W20.PAIR')
    _fields(_field(pair, 'build', 'W20.PAIR'), dict(
        code=W20_CODE, raw_data=W20_DATA, elf=W20_ELF, production_lock=SOURCE_LOCK,
        anchor_c_reference_only=True, calls=_build_calls(),
        symbols={name: dict(pc=pc, bytes=size) for name, (pc, size) in SYMBOLS.items()}),
        'W20.PAIR.build')
    _loader(pair, 'W20.PAIR', W20_CODE, W20_DATA, W20_RUNTIME)
    _same(_field(pair, 'wrong_parent', 'W20.PAIR'),
          {'new-code-prior-data': NO_LOAD, 'prior-code-new-data': NO_LOAD}, 'W20.PAIR.wrong_parent')
    _fields(boot, dict(mode='final', physical=False, production_selected=False,
                       schema='w20-reset-final', scope='loaded-rv32-reset-observation/no-manual-release'),
            'W20.BOOT')
    view = _field(_field(boot, 'views', 'W20.BOOT'), 'startup', 'W20.BOOT.views')
    _same(view, _startup(), 'W20.BOOT.views.startup')
    # Exact original receipt bytes, not a digest supplied by the caller or a
    # semantic check that would allow arbitrary reserialization.
    _same(_sha(bundle.pair), W20_PAIR_SHA, 'W20.PAIR.file_sha256')
    _same(_sha(bundle.boot), W20_BOOT_SHA, 'W20.BOOT.file_sha256')
    return view


def normalized_pop_sha256():
    """SHA-256 of the expected compact JSON pop skeleton (status word omitted)."""
    return _sha(_compact([[i, ['request', 76, 64], ['status', 76], ['release', 76, 0]]
                          for i in range(N)]))


def _normalized():
    digest = normalized_pop_sha256()
    _same(digest, NORMALIZED_SHA, 'expected normalized pop digest')
    return digest


def _pop_summary(child, digest):
    status = None if child else 65536

    def endpoint(ident):
        return [ident, ['request', 76, 64], ['status', 76, status], ['release', 76, 0]]

    pcs = ((0x8405702e, 0x84057030, 0x8405708a) if child
           else (0x84004c40, 0x84004c44, 0x84004cb0))
    return dict(call=CALL, entry=NEW_POP if child else OLD_POP, link=LINK,
                counts=dict(call=N, entry=N, **{'return': N}),
                first=endpoint(0), last=endpoint(N - 1), normalized=digest,
                port_accesses=3 * N,
                port_pcs={op: [pc] for op, pc in zip(('request', 'status', 'release'), pcs)},
                status_discarded=N if child else 0, status_values=[] if child else [status],
                observer_writes=False, hardware_grant_observed=False)


def verify_w22(w20, w22):
    """Check actual W22 BOOT/PAIR bytes against actual W20 BOOT/PAIR bytes."""
    parent = verify_w20(w20)
    pair = _object(w22.pair, 'W22.PAIR')
    boot = _object(w22.boot, 'W22.BOOT')
    _fields(pair, dict(experimental=True, hardware=False, production_selected=False), 'W22.PAIR')
    _fields(_field(pair, 'build', 'W22.PAIR'), dict(
        code=W22_CODE, data=W22_DATA, elf=W22_ELF, body_sha256=W22_BODY, bytes=144,
        parent_code=W20_CODE, parent_data=W20_DATA, parent_receipt=_sha(w20.pair),
        source_lock=SOURCE_LOCK, route_sha256=W22_ROUTE,
        site=SITE, original=OLD_POP, target=NEW_POP, call=CALL, return_pc=LINK,
        rejected_header_page=dict(at=0x84056000, end=2214945214, component='headers')),
        'W22.PAIR.build')
    _loader(pair, 'W22.PAIR', W22_CODE, W22_DATA, W22_RUNTIME)
    _same(_field(pair, 'mixed', 'W22.PAIR'),
          {'new-code-w20-data': NO_LOAD, 'w20-code-new-data': NO_LOAD}, 'W22.PAIR.mixed')
    digest = _normalized()
    # Parent and child here are two W22 observed views. The older W20 receipt
    # provides the startup fingerprint, not W22's native pop access summary.
    _same(boot, dict(
        schema='w22-buffer-cold/v1', scope='loader-published-cold-owner/no-device-grant-inference',
        physical=False, production_selected=False, pair=_sha(w22.pair), parent_boot=_sha(w20.boot),
        views=dict(parent=parent, child=dict(parent, pre=_pre(W22_CODE, W22_RUNTIME))),
        pops=dict(parent=_pop_summary(False, digest), child=_pop_summary(True, digest))),
        'W22.BOOT')
    _same(_sha(w22.pair), W22_PAIR_SHA, 'W22.PAIR.file_sha256')
    return _report(digest, boot['pops'], synthetic=False)


def verify_synthetic(w20, capture):
    """Validate one explicitly synthetic envelope. Never used by verify_w22."""
    parent = verify_w20(w20)
    fixture = _object(capture, 'synthetic')
    child = dict(parent, pre=_pre(SYNTHETIC_CODE, SYNTHETIC_RUNTIME))
    digest = _normalized()
    _same(fixture, dict(schema=SYNTHETIC_SCHEMA, synthetic=True,
                       w20_boot=_sha(w20.boot), w20_pair=_sha(w20.pair), child_view=child,
                       child_view_sha256=_sha(_compact(child)), pop=_pop_summary(True, digest)),
          'synthetic')
    return _report(digest, dict(child=fixture['pop']), synthetic=True)


def _report(digest, pops, *, synthetic):
    return dict(result='synthetic-fixture-match' if synthetic else 'published-w22-receipts-match',
                w20_view='startup', normalized_pop_sha256=digest, synthetic=synthetic,
                pop_counts={name: row['counts'] for name, row in pops.items()},
                status={name: dict(architectural_values=row['status_values'],
                                   discarded_reads=row['status_discarded']) for name, row in pops.items()},
                descriptor_effects=8192, ring_publications=2, closed_cpu_samples=5,
                production_selected=False, physical=False, hardware_grant_observed=False,
                joint_instruction_trace=False)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--w20-proof-dir', default=os.environ.get('W20_PROOF_DIR'))
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--w22-proof-dir', help='actual W22 BOOT/PAIR directory (default W22_NEW_PROOF_DIR)')
    mode.add_argument('--synthetic-capture', help='explicit synthetic fixture input instead of W22 receipts')
    args = p.parse_args(argv)
    if not args.w20_proof_dir:
        p.error('set W20_PROOF_DIR or --w20-proof-dir')
    child_dir = args.w22_proof_dir or os.environ.get('W22_NEW_PROOF_DIR')
    if args.synthetic_capture is None and not child_dir:
        p.error('set W22_NEW_PROOF_DIR or --w22-proof-dir for actual receipt verification')
    try:
        w20 = Bundle.read(args.w20_proof_dir)
        if args.synthetic_capture is not None:
            result = verify_synthetic(w20, _read(args.synthetic_capture))
        else:
            result = verify_w22(w20, Bundle.read(child_dir))
    except Refused as exc:
        print(f'refused: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
