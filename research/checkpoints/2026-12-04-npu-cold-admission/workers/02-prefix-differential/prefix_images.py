"""Bind exact loader views; no raw-DATA fallback and no firmware installation."""
from dataclasses import dataclass
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from prefix_contract import (
    BODY, CEILING, CODE, DATA_WORDS, DETOUR, ENTRY, GATE, JOIN, NATIVE_CALLS, NATIVE_WIDTHS,
    PAGE, PROLOGUE, SERVICES, jump, need, width,
)

PRIMARY_DIR = '2026-12-04-primary-rx-workers'
# s7 loader.rows.parent and loader.rows.candidate (copied, raw data, runtime data).
# Keep the parent pins independent of both the local cache and the pending cold receipt.
PINS = {
    'selected': ('3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b',
                 '0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf',
                 '63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6'),
    'primary': ('9abef96dc13eb115d31989f3c363b54bae2d818941f16eb4724f204c7338e47b',
                '00cd54d81c44575e747e75cb3463fe179fd4ab29655f4346612353e7fb3b4cf0',
                '8de9d1fa3a0254a14f7e28a29d7cd2bc2b08041f344a867985f73248c30c896b'),
}


def digest(blob):
    return sha256(blob).hexdigest()


def unique_keys(pairs):
    out = {}
    for k, v in pairs:
        need(k not in out, f'duplicate receipt field {k!r}')
        out[k] = v
    return out


def receipt(path):
    blob = path.read_bytes()
    doc = json.loads(blob, object_pairs_hook=unique_keys)
    need(isinstance(doc, dict), f'{path.name}: expected a receipt object')
    return doc, digest(blob)


def same_receipt(actual, expected, name):
    # Compare the whole JSON object, including build/source/ELF and negative rows.
    # JSON serialization also distinguishes false from 0.
    need(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True),
         f'fresh publication differs from {name}')


def successful(row):
    return (isinstance(row, dict) and type(row.get('result')) is int and row['result'] == 0
            and all(row.get(k) is True for k in ('checked_pair', 'exposed', 'published'))
            and type(row.get('copies')) is int and row['copies'] == 2
            and type(row.get('requests')) is int and row['requests'] == 2)


def row_pins(row):
    vals = tuple(row.get(k) for k in ('copied', 'data', 'runtime_data'))
    need(successful(row) and all(isinstance(v, str) and len(v) == 64 and
         all(c in '0123456789abcdef' for c in v) for v in vals) and row.get('code') == vals[0],
         'not a checked, copied CODE / published DATA pin row')
    return vals


def check_view(pair, pins, label):
    need(isinstance(pair, (tuple, list)) and len(pair) == 2 and all(type(b) is bytes for b in pair),
         f'{label}: need a CODE/live-DATA byte pair')
    need((digest(pair[0]), digest(pair[1])) == (pins[0], pins[2]),
         f'{label}: CODE/live-DATA pin mismatch (raw or mixed DATA is not a loader view)')


def objects(value):
    if isinstance(value, dict):
        yield value
        for v in value.values():
            yield from objects(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from objects(v)


def bind_cold_positive(doc, pair, label, pinned=None):
    # s1 does not name the pending receipt's row paths. Match a coherent positive
    # with the s7 row semantics, not individual hashes anywhere in the JSON.
    need(isinstance(pair, (tuple, list)) and len(pair) == 2 and all(type(b) is bytes for b in pair),
         f'{label}: need a CODE/live-DATA byte pair')
    code, live = map(digest, pair)
    pins = {row_pins(row) for row in objects(doc) if successful(row)
            and (row.get('copied'), row.get('runtime_data')) == (code, live)}
    need(len(pins) == 1, f'{label}: no unambiguous positive copied CODE/live-DATA row in COLD_PAIR.json')
    found, = pins
    need(pinned is None or pinned == found, f'{label}: COLD selected pin differs from s7')
    return found


def code_at(code, addr, length):
    p = addr - CODE
    need(0 <= p and p + length <= len(code), f'CODE slice is out of range at {addr:#010x}')
    return code[p:p + length]


def check_native(code):
    need(code_at(code, ENTRY, 6) == PROLOGUE, 'native public prologue differs from e330/e332/e334')
    for pc, n in NATIVE_WIDTHS.items():
        need(width(code_at(code, pc, n)) == n, f'native instruction width differs at {pc:#010x}')
    for pc, svc in NATIVE_CALLS.items():
        target, = (pc for pc, name in SERVICES.items() if name == svc)
        need(jump(pc, code_at(code, pc, 4)) == (1, target), f'native {svc} JAL differs at {pc:#010x}')
    need(jump(JOIN, code_at(code, JOIN, 4)) == (1, GATE), 'not the selected e37a JAL ra -> 84047000')
    code_at(code, GATE, width(code_at(code, GATE, 2)))


def body_widths(body):
    pc = 0
    out = {}
    while pc < len(body):
        n = width(body[pc:pc + 2])
        need(pc + n <= len(body), 'truncated candidate instruction')
        out[BODY + pc] = n
        pc += n
    return out


def check_overlay(parent, cold, meta, pins):
    """Independent CODE delta against the corrected primary, not selected raw CODE."""
    s, b, end = DETOUR - CODE, BODY - CODE, CEILING - CODE
    need(len(parent) == len(cold) and len(cold) >= end, 'cold CODE size/window mismatch')
    hook = cold[s:s + 4]
    need(jump(DETOUR, hook) == (0, BODY), 'e336 is not a no-link JAL to the proposed w17_enter')
    need(cold[:s] == parent[:s] and cold[s + 4:b] == parent[s + 4:b] and cold[end:] == parent[end:],
         'cold changed CODE outside e336 and the proposed .cold_prefix window')
    changed = max((i + 1 for i, (old, new) in enumerate(zip(parent[b:end], cold[b:end])) if old != new), default=0)
    need(changed > 0, 'no resident candidate instructions')
    if 'body_bytes' in meta:
        n = meta['body_bytes']
        need(type(n) is int and changed <= n <= end - b, 'invalid receipt body extent')
        basis = 'receipt build.body_bytes'
    else:
        # No section-size field is promised by s1. Cover the actual changed
        # instructions, including an unchanged high halfword of the last one.
        n = 0
        while n < changed:
            n += width(cold[b + n:min(b + n + 2, end)])
        need(n <= end - b, 'candidate ends in a partial instruction')
        basis = 'observed CODE delta (not an ELF section size)'
    body = cold[b:b + n]
    need(parent[b:b + n] == bytes(n) and cold[b + n:] == parent[b + n:],
         'candidate overwrites non-vacant parent bytes or exceeds the bound body')
    for key, expected in dict(site=DETOUR, entry=BODY, hook=hook.hex(), body_sha256=digest(body),
                              code=pins[0], data=pins[1]).items():
        if key in meta:
            need(meta[key] == expected, f'cold build.{key} disagrees with the observed overlay/pair')
    body_widths(body)
    return n, basis


@dataclass(frozen=True)
class Image:
    variant: str
    code: bytes
    data: bytes
    data_base: int
    data_base_basis: str
    receipt_sha256: str
    body_bytes: int = 0
    body_basis: str = ''


def mapping_base(image_api, supplied):
    need(getattr(image_api, 'CODE', None) == CODE, 'project CODE base differs from s5')
    exported = getattr(image_api, 'DATA', None)
    if type(exported) is int:
        need(supplied is None or supplied == exported, '--data-base disagrees with primary_build.image.DATA')
        base, basis = exported, 'primary_build.image.DATA'
    else:
        need(supplied is not None, 'project did not export image.DATA; pass --data-base from the checked loader map')
        base, basis = supplied, 'explicit checked-loader-map input (not image metadata)'
    need(type(base) is int and 0 <= base <= min(DATA_WORDS) and base % PAGE == 0, 'invalid DATA map base')
    return base, basis


def module_at(name, directory):
    mod = import_module(name)
    need(Path(mod.__file__).resolve() == (directory / (name + '.py')).resolve(), f'{name}: wrong module origin')
    return mod


def load_images(checkpoint, primary_cache=None, tmp_dir='/dev/shm', data_base=None):
    """Fresh cold_build.published (s1); primary_build.published or s4 cache (s4-s7)."""
    checkpoint = Path(checkpoint).resolve()
    primary_dir = checkpoint.with_name(PRIMARY_DIR)
    parent_doc, parent_sha = receipt(primary_dir / 'PRIMARY_PAIR.json')
    cold_doc, cold_sha = receipt(checkpoint / 'COLD_PAIR.json')
    parent_rows = parent_doc['loader']['rows']
    for variant, row in (('selected', 'parent'), ('primary', 'candidate')):
        need(row_pins(parent_rows[row]) == PINS[variant], f'{variant}: PRIMARY_PAIR.json differs from s7')
    sys.path[:0] = [str(checkpoint), str(primary_dir)]
    primary = module_at('primary_build', primary_dir)
    base, base_basis = mapping_base(primary.image, data_base)
    if primary_cache is None:
        with TemporaryDirectory(dir=tmp_dir) as t:
            parents, fresh = primary.published(Path(t))
        same_receipt(fresh, parent_doc, 'PRIMARY_PAIR.json')
        selected, corrected = parents
    else:
        selected, corrected = (tuple((Path(primary_cache) / v / k).read_bytes() for k in ('CODE', 'DATA'))
                               for v in ('selected', 'primary'))
    for label, pair in (('selected', selected), ('primary', corrected)):
        check_view(pair, PINS[label], label)
        check_native(pair[0])
    need(code_at(selected[0], ENTRY, 0xC4) == code_at(corrected[0], ENTRY, 0xC4),
         'selected and primary public wrappers differ')

    cold_build = module_at('cold_build', checkpoint)
    with TemporaryDirectory(dir=tmp_dir) as t:
        (cold_selected, proposed), fresh = cold_build.published(Path(t))
    same_receipt(fresh, cold_doc, 'COLD_PAIR.json')
    need(cold_selected == selected, 'cold publication did not use the exact selected view')
    bind_cold_positive(cold_doc, cold_selected, 'cold selected', PINS['selected'])
    new_pins = bind_cold_positive(cold_doc, proposed, 'cold candidate')
    meta = cold_doc.get('build', {})
    need(isinstance(meta, dict), 'invalid cold build metadata')
    need(not any(d.get('production_selected') is True for d in (cold_doc, meta, cold_doc.get('loader', {}))),
         'unexpected production selection in cold receipt')
    n, basis = check_overlay(corrected[0], proposed[0], meta, new_pins)
    out = (Image('selected', *selected, base, base_basis, parent_sha),
           Image('primary', *corrected, base, base_basis, parent_sha),
           Image('cold', *proposed, base, base_basis, cold_sha, n, basis))
    for img in out:
        need(max(DATA_WORDS) + 4 <= base + len(img.data) <= 1 << 32, f'{img.variant}: DATA map misses prefix words')
    return out
