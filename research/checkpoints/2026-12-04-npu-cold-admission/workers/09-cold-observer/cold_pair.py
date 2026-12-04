"""Publication checks for the corrected primary and optional cold-prefix overlay."""
from dataclasses import dataclass
from hashlib import sha256
import io
import json

from cold_trace import BRIDGE, CEILING, GATE, GATE_CALL, HELPERS, NATIVE_CALLS, SLOT, need, span, transfer

# Corrected pins: primary_cold.py and PRIMARY_COLD.json, not the draft worker PAIR.
PRIMARY_PAIR = '217750e3af23df6bb2f9c1a329c1b5d6c7bcecb38bafeb613ff2aac3ef63c082'
STAGE_PAIR = '0b7a7a3af054888b5a8dbf84d7ca032578f35fbddf788d2b8a2163b41e15a6ab'
PRIMARY = dict(code='9abef96dc13eb115d31989f3c363b54bae2d818941f16eb4724f204c7338e47b',
               data_raw='00cd54d81c44575e747e75cb3463fe179fd4ab29655f4346612353e7fb3b4cf0',
               data_published='8de9d1fa3a0254a14f7e28a29d7cd2bc2b08041f344a867985f73248c30c896b')
# Left ('parent') row of primary_build.published, as bound by the corrected launcher via s5.
PRIMARY_LEFT = dict(code='3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b',
                    data_raw='0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf',
                    data_published='63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6')


@dataclass(frozen=True)
class View:
    code: bytes
    data: bytes
    identity: dict
    linked: tuple = None       # candidate CODE hook range, exclusive end
    c_entry: int = None        # only from a matching build ELF


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(obj):
    return (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + '\n').encode('utf-8')


def pair(item):
    need(isinstance(item, (tuple, list)) and len(item) == 2 and
         all(isinstance(v, (bytes, bytearray, memoryview)) and len(v) for v in item),
         'Publication must supply nonempty CODE and DATA byte strings')
    return tuple(map(bytes, item))


def ids(raw, live):
    need(raw[0] == live[0] and 0 < len(raw[1]) == len(live[1]) <= 0x8000 and raw[1] != live[1],
         'Not a raw/published CODE and checked DATA pair')
    return dict(code=digest(live[0]), data_raw=digest(raw[1]), data_published=digest(live[1]))


def bind_primary(saved, saved_stage, result):
    need(digest(saved) == PRIMARY_PAIR and digest(saved_stage) == STAGE_PAIR, 'Wrong predecessor receipt pins')
    views, proof = result
    need(canonical(proof) == saved, 'Fresh primary loader receipt differs from pinned PRIMARY_PAIR.json')
    build, loader = proof['build'], proof['loader']
    stage = json.loads(saved_stage)['build']
    need((build['code'], build['data']) == (PRIMARY['code'], PRIMARY['data_raw']) and
         (build['parent_code'], build['parent_data'], build['stage_pair']) == (stage['code'], stage['data'], STAGE_PAIR),
         'Wrong corrected primary build or stage ancestry')
    need(proof['hardware'] is False and proof['installable'] is False and
         build['production_selected'] is False and loader['production_selected'] is False,
         'Wrong primary experiment mode')
    checked = []
    for case, pins, view in zip(('parent', 'candidate'), (PRIMARY_LEFT, PRIMARY), views, strict=True):
        row = loader['rows'][case]
        need(all(row[k] is True for k in ('checked_pair', 'exposed', 'published')) and
             (row['result'], row['requests'], row['copies']) == (0, 2, 2), 'Unqualified primary loader row')
        code, data = pair(view)
        need((row['code'], row['data'], row['copied'], row['runtime_data'], digest(code), digest(data)) ==
             (pins['code'], pins['data_raw'], pins['code'], pins['data_published'], pins['code'], pins['data_published']),
             'Wrong primary checked CODE/runtime DATA')
        checked.append(View(code, data, dict(via='primary_build.published', receipt_sha256=PRIMARY_PAIR, **pins)))
    left, baseline = checked
    return left, baseline, build, stage


def wrapper_bind(code, base, *, candidate):
    # The unselected native disassembly targets f832, not the selected gate. Never accept that JAL here.
    expected = {**NATIVE_CALLS, GATE_CALL: GATE}
    result = {}
    for pc, target in expected.items():
        rd = 1
        if pc == SLOT and candidate:
            target, rd = BRIDGE, 0
        raw = span(code, base, pc, 4)
        need(transfer(pc, raw) == (target, rd), f'Wrong selected JAL at {pc:#x}')
        result[hex(pc)] = dict(instruction=raw.hex(), target=target, rd=rd)
    return result


def cold_elf(tmp, code, base):
    """Read optional direct-build link evidence; do not load ELF into a VM."""
    paths = sorted(tmp.rglob('*.elf'))
    if not paths:
        return None
    from elftools.elf.elffile import ELFFile

    found = {}
    for path in paths:
        raw = path.read_bytes()
        if not raw.startswith(b'\x7fELF'):
            continue
        elf = ELFFile(io.BytesIO(raw))
        section = elf.get_section_by_name('.cold_prefix')
        if section is None or elf['e_type'] != 'ET_EXEC':
            continue
        need(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_RISCV', 'Wrong cold ELF header')
        need(section['sh_addr'] == BRIDGE and section['sh_type'] == 'SHT_PROGBITS' and section['sh_flags'] == 6,
             'Wrong .cold_prefix section identity')
        alloc = [s.name for s in elf.iter_sections() if s['sh_size'] and s['sh_flags'] & 2]
        need(alloc == ['.cold_prefix'], 'Additional nonempty allocatable cold ELF section')
        body = section.data()
        need(0 < len(body) <= CEILING-BRIDGE and span(code, base, BRIDGE, len(body)) == body,
             'Link section does not match raw candidate CODE')
        symtab = elf.get_section_by_name('.symtab')
        need(symtab is not None, 'Missing cold prefix symbols')
        symbols = {}
        for name in ('w17_enter', 'w17_setup_prefix'):
            matches = symtab.get_symbol_by_name(name)
            need(matches and len(matches) == 1, f'No unique {name} symbol')
            sym = matches[0]
            idx, addr = sym['st_shndx'], sym['st_value']
            need(type(idx) is int and elf.get_section(idx).name == '.cold_prefix' and
                 BRIDGE <= addr < BRIDGE+len(body) and not addr & 1, f'Unbound {name} symbol')
            symbols[name] = addr
        need(symbols['w17_enter'] == BRIDGE < symbols['w17_setup_prefix'], 'Wrong bridge/C entry order')
        key = digest(raw)
        found[key] = dict(elf_sha256=key, body_bytes=len(body), body_sha256=digest(body), symbols=symbols)
    need(len(found) <= 1, 'Ambiguous generated .cold_prefix executable')
    return next(iter(found.values()), None)


def overlay(baseline_code, candidate_code, base, link):
    body_size = link['body_bytes'] if link else CEILING-BRIDGE
    need(type(body_size) is int and 0 < body_size <= CEILING-BRIDGE, 'Invalid cold prefix link extent')
    slot = span(candidate_code, base, SLOT, 4)
    body = span(candidate_code, base, BRIDGE, body_size)
    s, e = SLOT-base, BRIDGE-base
    need(transfer(SLOT, slot) == (BRIDGE, 0) and len(baseline_code) == len(candidate_code) and
         candidate_code == baseline_code[:s] + slot + baseline_code[s+4:e] + body + baseline_code[e+body_size:] and
         body != baseline_code[e:e+body_size], 'Not the sole cold-prefix hook and overlay on corrected primary CODE')
    if link:
        need(digest(body) == link['body_sha256'], 'Cold ELF body hash mismatch')
    wrapper_bind(candidate_code, base, candidate=True)
    return BRIDGE, BRIDGE+body_size


def bind_cold(*, raw_result, published_result, saved, baseline, primary_left, base, descriptor,
              link, check_live_data):
    selected, primary, new, _metadata = raw_result
    selected, primary, new = map(pair, (selected, primary, new))
    need(primary[0] == baseline.code and digest(primary[1]) == baseline.identity['data_raw'],
         'cold_build did not use the pinned corrected primary raw parent')
    live, proof = published_result
    left, candidate = map(pair, live)
    need(isinstance(proof, dict) and proof, 'Missing fresh cold_build.published receipt')
    if saved is not None:
        need(canonical(proof) == saved, 'Fresh cold loader receipt differs from COLD_PAIR.json')
    # The interface calls the left row "selected_live". Resolve which one it is by exact bytes,
    # not by calling an older selected image the corrected primary baseline.
    if left[0] == baseline.code:
        need(left == (baseline.code, baseline.data), 'Wrong live DATA in cold publisher primary row')
        left_kind = 'corrected_primary'
        left_ids = ids(primary, left)
        baseline = View(*left, dict(baseline.identity, via='cold_build.published (cross-checked with primary_build.published)'))
    else:
        left_kind = 'selected_not_used_as_primary'
        left_ids = ids(selected, left)
        if left[0] == primary_left.code:
            need(left[1] == primary_left.data and left_ids['data_raw'] == primary_left.identity['data_raw'],
                 'Wrong checked DATA for known selected row')
    candidate_ids = ids(new, candidate)
    check_live_data(descriptor, primary[1], baseline.data, new[1], candidate[1])
    linked = overlay(baseline.code, candidate[0], base, link)
    c_entry = link['symbols']['w17_setup_prefix'] if link else None
    identity = dict(via='cold_build.published', **candidate_ids, cold_build_left_role=left_kind,
                    cold_build_left_identity=left_ids, fresh_receipt_sha256=digest(canonical(proof)),
                    saved_cold_pair_matched=saved is not None, exact_elf_overlay=link,
                    checked_code_window=dict(start=linked[0], end_exclusive=linked[1]),
                    offline_layout='exact .cold_prefix' if link else 'bounded overlay; no linked C symbol evidence')
    return baseline, View(*candidate, identity, linked, c_entry)
