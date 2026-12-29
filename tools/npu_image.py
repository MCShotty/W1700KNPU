"""Checked EN7581/MT7996 raw-image assembly; physical loader contracts are separate."""
import hashlib
import io
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_RISCV, CS_MODE_RISCV32, CS_MODE_RISCVC
from elftools.elf.elffile import ELFFile

CODE, SRAM = 0x84000000, 0x3e900000
CODE_LIMIT, DATA_LIMIT = 0x200000, 0x10000
CODE_SHA = 'e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643'
DATA_SHA = '61a75afb052feed2ceb2f3023e16f50317c05c78f9c8e564bf01924ce39c7ec1'
TX3_PAIR = ('e6bc914ccc087e963a431279fc5759006e7449183da63b97a4c4f9770ae6e525',
            'ad905cb06b54b4f3f84308895c8de1bf9296ccec799bc20ef5aef0d14e000512')
ORIGINAL_CODE_BYTES, ORIGINAL_DATA_BYTES = 122336, 3084
TX5_PAIR = ('af4cd9ec50cebea293a3de19b3fd1e5dc3b7d6812d8a7410ffb32b311982102f',
            '870648c78fedfca7eee6ed516b4af56e27c79317ae1bde4bd7db1e4931545425')
COLD_RING_CALL, COLD_RING_ENTRY = CODE + 0xe37a, CODE + 0x47000
TX6_PAIR = ('49ba6adb156d115dc0aaebae8a9b16632b0eeba5cb65cf090baa32a5817109b4',
            'e73c5866451df708806c18c8a7511f8626754ab348d57fce7ba4a8581732ee13')
RX_PUBLISH_SITE, RX_PUBLISH_ENTRY = CODE + 0xf5fe, CODE + 0x5402c
RX_PUBLISH_SYMBOL, RX_PUBLISH_BEFORE = 'w1700k_rx_publish_owner', 'a2471cc0'
CDM4_SITE, CDM4_ENTRY = CODE + 0x9eb6, CODE + 0x55000
CDM4_SYMBOL, CDM4_BEFORE = 'w1700k_cdm4_forward', 'ef504033'
CDM4_SUBMIT = CODE + 0x55600
# Disabled tail call, successful dispatch after a miss, and a leased handoff.
CDM4_SUBMIT_CALLS = ((CDM4_ENTRY + 0x0c, 0), (CDM4_ENTRY + 0x256, 1), (CDM4_ENTRY + 0x282, 1))
CDM4_HEADER = SRAM + 0x4758
CDM4_BYTES = struct.pack('<4I', 0x31445741, 4, 0x5000, 512)
CDM4_INDEX, CDM4_INDEX_BYTES = CODE + 0x110000, 32768 * 8
# Historical layouts are valid only for their exact published pairs.
CDM4_V3_PAIR = ('fb13c3e964162476e9f0fca8cd60aae1f487b5973eaea62df348b000d10aa6c7',
                '14de5a1a57eece033535f0529e0bf51ab259cefa9966d27dcb57129371288a2b')
CDM4_V3_HEADER = (CDM4_HEADER, struct.pack('<4I', 0x31445741, 3, 0x5000, 512))
CDM4_V2_PAIR = ('62f9eca70774f6404e6a15a7bf55e1d1ad343b9b3bf6f54451dcd47149e738b0',
                '392c7db6b18cb8913d60087a36c5b40f60e608c8502ef7a55d665fa7c685d893')
CDM4_V2_HEADER = (SRAM + 0x4780, struct.pack('<4I', 0x31445741, 2, 0x5000, 512))
CDM4_V1_PAIR = ('bdb2188198f739d57fd0b669207a1d146184dee408469f92134319ca371aeca6',
                'c085f36a3c8203d08dd17a4d25930fdbf97564adc13c277c03628e7e9cae5614')
CDM4_V1_HEADER = (SRAM + 0x5c00, struct.pack('<4I', 0x31445741, 1, 0x4800, 128))
RX_PUBLISH_PROFILE = 'mt7996-native-cold-v3'
COMPONENTS = frozenset(('base', 'bridge', 'reset', 'allocator', 'txdone', 'order', 'headers',
                        'egress', 'packets', 'cold-pages', 'rx-stats', 'cold-packets', 'cold-tx', 'cold-descriptor', 'cold-tx-buffer', 'cold-rx-event', 'cold-txdone', 'cold-rx-pcie', 'cold-pcie-tail', 'cold-inode', 'rro-wire'))
TXDONE_RETURN = {0xb0a8: ('w1700k_txdone_retry', '97978fba'),
                 0xb1e8: ('w1700k_txdone_publish', 'a134631d0520'),
                 0xa5b6: ('w1700k_rx0_defer', '83270d00')}
HOOK_SITES = frozenset(CODE + offset for offset in (*TXDONE_RETURN,
    0x74, 0xf0, 0x188, 0xb24, 0xb36, 0x148a, 0x1500, 0x1582, 0x159e, 0x178e,
    0x1e78, 0x1e92, 0x1eea, 0x1f00, 0x1f3a, 0x30b2, 0x3f2e, 0x4a28, 0x4a3a,
    0x4b08, 0x4d80, 0x4d92, 0x5200, 0x52ca, 0x52d4, 0x53a6, 0x5c30, 0x5c82,
    0xa39a, 0xa3ae, 0xb546, 0xb7c8, 0xb8f6, 0xbb10, 0xbb1a, 0xbb9c, 0xbd48, 0xbd62, 0xbd86,
    0xc96c, 0xcb3e, 0xcbbe, 0xcbca, 0xcc0c, 0xcc1e, 0xcc4e, 0xcd3e, 0xcd8a,
    0xcd9e, 0xce1c, 0xcf10, 0xcf26, 0xd0ea, 0xd144, 0xd160, 0xddc0, 0xddd6,
    0xe440, 0xe4d4, 0xec7e, 0xecc2, 0xece6, 0xfe34,
    0xfc16, 0xfdda, 0xd638, 0xd66c, 0xd4be, 0xd4c6, 0xd584, 0xd588, 0xd5b8, 0xd5be, 0xdfd0,
    0x10164, 0xd8cc, 0xd8fc, 0xfbca,
    0xef98, 0xefba, 0xefd8, 0xf014, 0xf062, 0xf092,
    0xa630, 0xa638, 0xa644, 0xa6a6, 0xa6ae, 0xa6c6,
    0xeeb2, *range(0xeeb8, 0xef2c, 4), 0xef2c, 0xa672, 0xa678, 0xa67c, 0xfbb4, 0xb5ec,
    0xb45e, 0xb46a, 0xb530, 0xb53c, 0xb4b6, 0xb4ba, 0xb4c0, 0xb4ce, 0xb4d6, 0x4a62, 0x9b04,
    0x4aac, 0x4ad2, 0x4afa, 0x4b32, 0x4b5c, 0x4b60, 0xb54a, 0xb558, 0xfdc4, 0xba88,
    0xb9ae, 0xb9c0, 0xb9d2, 0xb9ea, 0xba00, 0xba0c, 0xba18, 0xba24, 0xba30,
    0xfc2c, 0xe0c4, 0xe0ce, 0xe0d8, 0xe0e0, 0xe0e8, 0xe0f0,
    0xe178, 0xe180, 0xe18a, 0xe196, 0xe1b4))
HOOK_WIDTHS = {CODE + offset: 6 for offset in (0x4d80, 0xeeb2, 0xa672, 0xb4ba, 0xb9ae, 0xb9c0, 0xb9d2, 0xb9ea, 0xb1e8)}
LOADER_SLOTS = {SRAM + 0x6300: 48, SRAM + 0x6380: 20, SRAM + 0x63a0: 8}
STARTUP_ADDRESS = SRAM + 0x6180
STARTUP_BYTES = struct.pack('<16I', 0x3153504e, 1, 64, *([0] * 13))
BRIDGE_EDIT = dict(site=CODE + 0x1b230, before=struct.pack('<I', 58879).hex(),
                   after=struct.pack('<I', 69632).hex())
PAIR_MAGIC, PAIR_VERSION, PAIR_PROFILE, PAIR_FLAGS = 0x32504e57, 2, 0x7996, 1
CODE_TAG_OFFSET, DESCRIPTOR_OFFSET, DESCRIPTOR_BYTES = 0x3f000, 0x6400, 128
RRO_MAILBOX_VENEER, RRO_COLD_READY_VENEER = 0x84100000, 0x84100004
RRO_SESSION_BYTES = 30588
CODE_TAG = struct.pack('<8I', PAIR_MAGIC, PAIR_VERSION, 32, PAIR_PROFILE,
                       DESCRIPTOR_OFFSET, DESCRIPTOR_BYTES, PAIR_FLAGS, 0)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def elf(path):
    result = ELFFile(io.BytesIO(Path(path).read_bytes()))
    require(result.elfclass == 32 and result.little_endian and result['e_machine'] == 'EM_RISCV',
            'wrong-elf-machine')
    require(result['e_type'] == 'ET_EXEC', 'unlinked-elf')
    for section in result.iter_sections():
        if section['sh_type'] in ('SHT_REL', 'SHT_RELA'):
            require(not section.num_relocations(), 'unresolved-relocations')
    table = result.get_section_by_name('.symtab')
    require(table is not None, 'missing-symbols')
    require(not any(s.name and s['st_shndx'] == 'SHN_UNDEF' for s in table.iter_symbols()), 'undefined-symbols')
    return result


def symbols(path):
    return {s.name: s['st_value'] for s in elf(path).get_section_by_name('.symtab').iter_symbols()
            if s.name and s['st_shndx'] != 'SHN_UNDEF'}


def jal(site, target, rd=0):
    offset = target - site
    require(rd in (0, 1) and not (site | target) & 1 and -(1 << 20) <= offset < (1 << 20), 'jal-range')
    immediate = offset & 0x1fffff
    word = ((immediate >> 20) << 31 | ((immediate >> 1) & 0x3ff) << 21 |
            ((immediate >> 11) & 1) << 20 | ((immediate >> 12) & 0xff) << 12 | rd << 7 | 0x6f)
    return struct.pack('<I', word)


def rx_publish_body():
    displaced = bytes.fromhex(RX_PUBLISH_BEFORE)
    fence = bytes.fromhex('0f00f00f')
    return displaced[:2] + fence + displaced[2:] + fence + jal(RX_PUBLISH_ENTRY + 12, RX_PUBLISH_SITE + 4)


def check_rx_publish_elf(binary, packed=None):
    symbols_ = binary.get_section_by_name('.symtab').get_symbol_by_name(RX_PUBLISH_SYMBOL) or []
    require(len(symbols_) == 1, 'wrong-rx-publish-symbol')
    sym = symbols_[0]
    require(sym['st_info']['type'] == 'STT_FUNC' and isinstance(sym['st_shndx'], int) and
            binary['e_entry'] == sym['st_value'] == RX_PUBLISH_ENTRY and sym['st_size'] == 16, 'wrong-rx-publish-symbol')
    allocated = [i for i,s in enumerate(binary.iter_sections()) if s['sh_flags'] & 2 and s['sh_size']]
    section = binary.get_section(sym['st_shndx'])
    require(allocated == [sym['st_shndx']] and section.name == '.rx_publish' and
            (section['sh_type'], section['sh_flags'], section['sh_addr'], section['sh_size']) ==
            ('SHT_PROGBITS', 6, RX_PUBLISH_ENTRY, 16), 'wrong-rx-publish-elf-section')
    body = section.data()
    require(body == rx_publish_body() and (packed is None or packed == body), 'wrong-rx-publish-elf-bytes')


def boundary(data, address):
    decoder = Cs(CS_ARCH_RISCV, CS_MODE_RISCV32 | CS_MODE_RISCVC)
    instructions = list(decoder.disasm(data, address))
    require(instructions and sum(i.size for i in instructions) == len(data), 'split-instruction')


def overlaps(left, right):
    return left[0] < right[1] and right[0] < left[1]


def descriptor(code, payload):
    require(len(payload) == DESCRIPTOR_OFFSET, 'descriptor-payload-size')
    fields = (PAIR_MAGIC, PAIR_VERSION, DESCRIPTOR_BYTES, PAIR_PROFILE, PAIR_FLAGS,
              CODE, len(code), DESCRIPTOR_OFFSET + DESCRIPTOR_BYTES, SRAM,
              0x6300, 0x6380, 20, 0x63a0, 8, 256, DESCRIPTOR_OFFSET)
    return struct.pack('<16I', *fields) + hashlib.sha256(code).digest() + hashlib.sha256(payload).digest()


def profile(hooks, edits, initializers, slots, *, previous=False, cold_rings=False, rx_publish=False, cdm4=False,
            cdm4_header=(CDM4_HEADER, CDM4_BYTES)):
    sites = HOOK_SITES - {CODE + off for off in TXDONE_RETURN} if previous else HOOK_SITES
    if cold_rings:
        sites = sites | {COLD_RING_CALL}
    if rx_publish:
        require(cold_rings and not previous, 'rx-publish-requires-cold-rings')
        sites = sites | {RX_PUBLISH_SITE}
    if cdm4:
        require(rx_publish, 'cdm4-requires-ordered-rx')
        sites = sites | {CDM4_SITE}
    require(len(hooks) == len(sites) and {p['site'] for p in hooks} == sites, 'incomplete-hook-set')
    for patch in hooks:
        return_hook = TXDONE_RETURN.get(patch['site'] - CODE)
        if return_hook:
            require(patch.get('component') == 'txdone' and (patch.get('symbol'), patch.get('before')) == return_hook,
                    'wrong-txdone-return-hook')
        require(len(bytes.fromhex(patch['before'])) == HOOK_WIDTHS.get(patch['site'], 4), 'hook-width')
        require(patch.get('rd', 0) == int(patch['site'] in (CODE + 0x52ca, COLD_RING_CALL, CDM4_SITE)), 'hook-link-register')
        if patch['site'] == COLD_RING_CALL:
            require((patch['before'],patch.get('component'),patch.get('symbol'),patch['target']) ==
                    ('ef10804b','cold-rings','w1700k_cold_ring_gate',COLD_RING_ENTRY), 'wrong-cold-ring-hook')
        if patch['site'] == CDM4_SITE or patch.get('component') == 'cdm4':
            require((patch['site'], patch['before'], patch.get('component'), patch.get('symbol'), patch['target']) ==
                    (CDM4_SITE, CDM4_BEFORE, 'cdm4', CDM4_SYMBOL, CDM4_ENTRY), 'wrong-cdm4-hook')
        if patch['site'] == RX_PUBLISH_SITE or patch.get('component') == 'rx-publish':
            require((patch['site'], patch['before'], patch.get('component'), patch.get('symbol'), patch['target']) ==
                    (RX_PUBLISH_SITE, RX_PUBLISH_BEFORE, 'rx-publish', RX_PUBLISH_SYMBOL, RX_PUBLISH_ENTRY),
                    'wrong-rx-publish-hook')
    require(len(edits) == 1 and all(edits[0].get(k) == v for k, v in BRIDGE_EDIT.items()), 'wrong-data-edit')
    require(initializers and initializers[0]['address'] == STARTUP_ADDRESS and
            bytes.fromhex(initializers[0]['bytes']) == STARTUP_BYTES, 'wrong-startup-initializer')
    if cdm4:
        require(len(initializers) == 2 and initializers[1]['address'] == cdm4_header[0] and
                bytes.fromhex(initializers[1]['bytes']) == cdm4_header[1], 'wrong-cdm4-header')
    else:
        require(len(initializers) == 1, 'wrong-startup-initializer')
    require(len(slots) == 3 and {s['address']: s['bytes'] for s in slots} == LOADER_SLOTS, 'wrong-loader-slots')


def check_target(patch, sections):
    if patch['site'] == COLD_RING_CALL:
        require(any(r['component']=='cold-rings' and r['section']=='.cold_ring' and r['flags']==6 and
                    r['start']==COLD_RING_ENTRY==patch['target'] and r['start']<r['end']<=COLD_RING_ENTRY+4096
                    for r in sections),'wrong-cold-ring-target')
    if patch['site'] - CODE in TXDONE_RETURN:
        require(any(row['component'] == 'txdone' and row['section'] == '.txdone_return_text' and
                    row['flags'] == 6 and CODE + 0x52800 == row['start'] <= patch['target'] < row['end'] <= CODE + 0x53000
                    for row in sections), 'wrong-txdone-return-target')
    if patch['site'] == CODE + 0x52d4:
        require(patch['target'] == CODE + 0x52e4 and patch['symbol'] is None and
                patch['component'] == 'reset', 'wrong-native-continuation')
    else:
        require(patch['symbol'] and any(row['component'] == patch['component'] and row['flags'] & 4 and
                row['start'] <= patch['target'] < row['end'] for row in sections), 'nonexecuting-target')


def assemble(code, data, components, patches, edits=(), initializers=(), loader_slots=()):
    require(sha(code) == CODE_SHA and sha(data) == DATA_SHA, 'wrong-original-pair')
    cold_rings = 'cold-rings' in components
    rx_publish = 'rx-publish' in components
    cdm4 = 'cdm4' in components
    profile(patches, edits, initializers, loader_slots, cold_rings=cold_rings, rx_publish=rx_publish, cdm4=cdm4)
    require(set(components) == COMPONENTS | ({'cold-rings'} if cold_rings else set()) |
            ({'rx-publish'} if rx_publish else set()) | ({'cdm4'} if cdm4 else set()), 'incomplete-components')
    sections, occupied, tables, sizes = [], [], {}, {}
    provenance = {}
    for name, path in components.items():
        binary = elf(path)
        tables[name] = {s.name: s['st_value'] for s in binary.get_section_by_name('.symtab').iter_symbols() if s.name}
        sizes[name] = {s.name: s['st_size'] for s in binary.get_section_by_name('.symtab').iter_symbols() if s.name}
        if name == 'cdm4':
            require(binary['e_entry'] == tables[name].get(CDM4_SYMBOL) == CDM4_ENTRY and
                    tables[name].get('w1700k_cdm4_submit') == CDM4_SUBMIT and
                    tables[name].get('w1700k_cdm4_log') == CODE + 0x48f4, 'wrong-cdm4-entry')
            submit = binary.get_section_by_name('.cdm4_submit')
            require(submit is not None and submit['sh_addr'] == CDM4_SUBMIT and
                    submit['sh_size'] == sizes[name].get('w1700k_cdm4_submit') and
                    submit['sh_type'] == 'SHT_PROGBITS' and submit['sh_flags'] == 6,
                    'wrong-cdm4-submit')
            # Pin the whole service including both return paths. The
            # private handoff relies on s10 + 16, sp + 43 and the caller
            # reloading s5, s8 and s9 before their next use.
            require(sha(code[0x9da4:0x9fc8]) ==
                    'efa6050378dcba45d1eadd91b63a65f3de449177ce9d20c164c691688e5d0670' and
                    tables[name].get('w1700k_cdm4_resume') == CDM4_SITE + 4, 'wrong-cdm4-caller')
            require(tables[name].get('w1700k_cdm4_index') == CDM4_INDEX and
                    sizes[name].get('w1700k_cdm4_index') == CDM4_INDEX_BYTES, 'wrong-cdm4-index')
        if name == 'rx-publish':
            check_rx_publish_elf(binary)
        provenance[name] = dict(path=str(path), sha256=sha(Path(path).read_bytes()))
        for section in binary.iter_sections():
            if not section['sh_flags'] & 2 or not section['sh_size']:
                continue
            start, end = section['sh_addr'], section['sh_addr'] + section['sh_size']
            require(CODE + 0x40000 <= start < end <= CODE + CODE_LIMIT, 'section-aperture')
            require(not any(overlaps((start, end), span) for span in occupied), 'section-overlap')
            occupied.append((start, end))
            payload = bytes(section['sh_size']) if section['sh_type'] == 'SHT_NOBITS' else section.data()
            require(len(payload) == section['sh_size'], 'section-size')
            row = dict(component=name, section=section.name, start=start, end=end,
                       zero_fill=section['sh_type'] == 'SHT_NOBITS', flags=section['sh_flags'], sha256=sha(payload))
            sections.append((row, payload))
    require(sections, 'missing-components')
    rro = tables['rro-wire']
    binding = dict(mailbox_veneer=RRO_MAILBOX_VENEER, cold_ready_veneer=RRO_COLD_READY_VENEER,
                   mailbox_target=rro.get('npu_emulation_rro_mailbox'),
                   cold_ready_target=rro.get('npu_emulation_rro_cold_ready'),
                   session_address=rro.get('npu_emulation_rro_session_state'),
                   session_bytes=RRO_SESSION_BYTES)
    require(rro.get('npu_emulation_rro_mailbox_veneer') == RRO_MAILBOX_VENEER and
            rro.get('npu_emulation_rro_cold_ready_veneer') == RRO_COLD_READY_VENEER and
            isinstance(binding['mailbox_target'], int) and
            isinstance(binding['cold_ready_target'], int) and
            sizes['rro-wire'].get('npu_emulation_rro_session_state') == RRO_SESSION_BYTES,
            'rro-symbol-layout')
    rro_bss = [row for row, _ in sections if row['component'] == 'rro-wire' and row['zero_fill']]
    require(len(rro_bss) == 1 and rro_bss[0]['end'] - rro_bss[0]['start'] == RRO_SESSION_BYTES and
            rro_bss[0]['start'] <= binding['session_address'] and
            binding['session_address'] + RRO_SESSION_BYTES <= rro_bss[0]['end'], 'rro-bss-layout')
    output_code = bytearray(max(row['end'] for row, _ in sections) - CODE)
    output_code[:len(code)] = code
    output_code[CODE_TAG_OFFSET:CODE_TAG_OFFSET + len(CODE_TAG)] = CODE_TAG
    for row, payload in sections:
        output_code[row['start'] - CODE:row['end'] - CODE] = payload
    for key, target in (('mailbox_veneer', 'mailbox_target'),
                        ('cold_ready_veneer', 'cold_ready_target')):
        site = binding[key]
        require(any(row['component'] == 'rro-wire' and row['flags'] & 4 and
                    row['start'] <= site < site + 4 <= row['end'] for row, _ in sections),
                'rro-veneer-section')
        require(output_code[site - CODE:site - CODE + 4] == jal(site, binding[target]),
                'rro-veneer-encoding')
    changed = []
    for patch in patches:
        site, target, rd = patch['site'], patch['target'], patch.get('rd', 0)
        before = bytes.fromhex(patch['before'])
        require(len(before) in (4, 6) and CODE <= site <= CODE + len(code) - len(before), 'hook-range')
        require(code[site - CODE:site - CODE + len(before)] == before, 'hook-preimage')
        boundary(before, site)
        require(patch['component'] in components, 'unknown-hook-component')
        if patch['symbol'] is not None:
            require(tables[patch['component']].get(patch['symbol']) == target, 'wrong-hook-symbol')
        check_target(patch, [row for row, _ in sections])
        after = jal(site, target, rd) + (b'\x01\x00' if len(before) == 6 else b'')
        require(patch.get('after', after.hex()) == after.hex(), 'hook-encoding')
        span = (site, site + len(before))
        require(not any(overlaps(span, previous) for previous in changed), 'edit-overlap')
        changed.append(span)
        output_code[site - CODE:site - CODE + len(after)] = after
        patch['after'] = after.hex()
    for edit in edits:
        site, before, after = edit['site'], bytes.fromhex(edit['before']), bytes.fromhex(edit['after'])
        require(len(before) == len(after) and CODE <= site <= CODE + len(code) - len(before), 'data-edit-range')
        require(code[site - CODE:site - CODE + len(before)] == before, 'data-edit-preimage')
        span = (site, site + len(before))
        require(not any(overlaps(span, previous) for previous in changed), 'edit-overlap')
        changed.append(span)
        output_code[site - CODE:site - CODE + len(after)] = after
    length = max([len(data), DESCRIPTOR_OFFSET] + [row['address'] - SRAM + len(bytes.fromhex(row['bytes'])) for row in initializers] +
                 [row['address'] - SRAM + row['bytes'] for row in loader_slots])
    require(len(data) <= length <= DATA_LIMIT, 'data-aperture')
    output_data = bytearray(length)
    output_data[:len(data)] = data
    spans = [(SRAM, SRAM + len(data))]
    for row in initializers:
        address, payload = row['address'], bytes.fromhex(row['bytes'])
        span = (address, address + len(payload))
        require(SRAM + 0x4754 <= span[0] < span[1] <= SRAM + DATA_LIMIT, 'initializer-range')
        require(not any(overlaps(span, old) for old in spans), 'initializer-overlap')
        spans.append(span)
        output_data[address - SRAM:address - SRAM + len(payload)] = payload
    for slot in loader_slots:
        address, size = slot['address'], slot['bytes']
        require(SRAM + 0x4754 <= address < address + size <= SRAM + DATA_LIMIT and not address & 3, 'loader-slot-range')
        span = (address, address + size)
        require(not any(overlaps(span, old) for old in spans), 'loader-slot-overlap')
        spans.append(span)
        require(output_data[address - SRAM:address - SRAM + size] == bytes(size), 'provisioned-loader-slot')
    require(length == DESCRIPTOR_OFFSET, 'descriptor-overlap')
    output_data.extend(descriptor(output_code, output_data))
    manifest = dict(format='w1700k-npu-pair-v2', profile=RX_PUBLISH_PROFILE if rx_publish else 'mt7996-native-cold-v2',
        original=dict(code_sha256=CODE_SHA, data_sha256=DATA_SHA),
        code=dict(base=CODE, bytes=len(output_code), sha256=sha(output_code)),
        data=dict(base=SRAM, bytes=len(output_data), sha256=sha(output_data)),
        components=provenance, sections=[row for row, _ in sections], rro_binding=binding,
        hooks=patches, edits=list(edits),
        initializers=list(initializers), loader_slots=list(loader_slots),
        loader_abi=dict(version=PAIR_VERSION, flags=PAIR_FLAGS, code_tag_offset=CODE_TAG_OFFSET,
                        descriptor_offset=DESCRIPTOR_OFFSET, descriptor_bytes=DESCRIPTOR_BYTES),
        loader_provisioned=False, physical_storage_or_containment_proved=False)
    validate(bytes(output_code), bytes(output_data), manifest)
    return bytes(output_code), bytes(output_data), manifest


def validate(code, data, manifest):
    """Check byte/manifest consistency, not authenticity or physical suitability."""
    rx_publish = manifest['profile'] == RX_PUBLISH_PROFILE
    require(manifest['format'] == 'w1700k-npu-pair-v2' and
            manifest['profile'] in ('mt7996-native-cold-v2', RX_PUBLISH_PROFILE), 'wrong-profile')
    binding = manifest.get('rro_binding')
    require(isinstance(binding, dict) and set(binding) ==
            {'mailbox_veneer', 'cold_ready_veneer', 'mailbox_target', 'cold_ready_target',
             'session_address', 'session_bytes'} and
            binding['mailbox_veneer'] == RRO_MAILBOX_VENEER and
            binding['cold_ready_veneer'] == RRO_COLD_READY_VENEER and
            binding['session_bytes'] == RRO_SESSION_BYTES, 'rro-binding')
    require(manifest['loader_abi'] == dict(version=PAIR_VERSION, flags=PAIR_FLAGS, code_tag_offset=CODE_TAG_OFFSET,
            descriptor_offset=DESCRIPTOR_OFFSET, descriptor_bytes=DESCRIPTOR_BYTES), 'wrong-loader-abi')
    require(manifest['loader_provisioned'] is False and manifest['physical_storage_or_containment_proved'] is False,
            'unsupported-acceptance-claim')
    require(manifest['original'] == dict(code_sha256=CODE_SHA, data_sha256=DATA_SHA), 'wrong-original-identity')
    for name, value, base, limit, minimum in (('code', code, CODE, CODE_LIMIT, ORIGINAL_CODE_BYTES),
                                             ('data', data, SRAM, DATA_LIMIT, ORIGINAL_DATA_BYTES)):
        row = manifest[name]
        require(row['base'] == base and minimum <= len(value) <= limit and row['bytes'] == len(value), 'image-size')
        require(row['sha256'] == sha(value), 'image-digest')
    hooks, edits, initializers, slots = [manifest[k] for k in ('hooks', 'edits', 'initializers', 'loader_slots')]
    # Only the two exact predecessor payloads may omit the return hooks on readback.
    pair_hashes = (sha(code), sha(data))
    call = COLD_RING_CALL - CODE
    cold_rings = ('cold-rings' in manifest['components'] or
                  code[call:call+4] == jal(COLD_RING_CALL, COLD_RING_ENTRY, 1))
    previous = not cold_rings and not any(p['site']-CODE in TXDONE_RETURN for p in hooks) and not any(
        r['section'] == '.txdone_return_state' for r in manifest['sections'])
    components = COMPONENTS | ({'cold-rings'} if cold_rings else set()) | ({'rx-publish'} if rx_publish else set())
    cdm4 = ('cdm4' in manifest['components'] or
            code[CDM4_SITE-CODE:CDM4_SITE-CODE+4] == jal(CDM4_SITE, CDM4_ENTRY, 1))
    if cdm4:
        components = components | {'cdm4'}
    cdm4_header = {CDM4_V1_PAIR: CDM4_V1_HEADER, CDM4_V2_PAIR: CDM4_V2_HEADER,
                   CDM4_V3_PAIR: CDM4_V3_HEADER}.get(
        pair_hashes, (CDM4_HEADER, CDM4_BYTES))
    profile(hooks, edits, initializers, slots, previous=previous, cold_rings=cold_rings,
            rx_publish=rx_publish, cdm4=cdm4, cdm4_header=cdm4_header)
    original = bytearray(code[:ORIGINAL_CODE_BYTES])
    for patch in hooks:
        site, before = patch['site'], bytes.fromhex(patch['before'])
        boundary(before, site)
        after = jal(site, patch['target'], patch.get('rd', 0)) + (b'\x01\x00' if len(before) == 6 else b'')
        require(patch['after'] == after.hex() and code[site - CODE:site - CODE + len(after)] == after, 'hook-readback')
        check_target(patch, manifest['sections'])
        original[site - CODE:site - CODE + len(before)] = before
    edit = edits[0]
    offset = edit['site'] - CODE
    require(code[offset:offset + 4].hex() == edit['after'], 'data-edit-readback')
    original[offset:offset + 4] = bytes.fromhex(edit['before'])
    require(sha(original) == CODE_SHA and sha(data[:ORIGINAL_DATA_BYTES]) == DATA_SHA, 'original-prefix-readback')
    expected_code = bytearray(len(code))
    expected_code[:ORIGINAL_CODE_BYTES] = code[:ORIGINAL_CODE_BYTES]
    require(code[CODE_TAG_OFFSET:CODE_TAG_OFFSET + len(CODE_TAG)] == CODE_TAG, 'code-tag-readback')
    expected_code[CODE_TAG_OFFSET:CODE_TAG_OFFSET + len(CODE_TAG)] = CODE_TAG
    occupied, found = [], set()
    for row in manifest['sections']:
        start, end = row['start'], row['end']
        require(row['component'] in components and CODE + 0x40000 <= start < end <= CODE + len(code), 'section-aperture')
        require(not any(overlaps((start, end), old) for old in occupied), 'section-overlap')
        occupied.append((start, end))
        found.add(row['component'])
        payload = code[start - CODE:end - CODE]
        require(sha(payload) == row['sha256'], 'section-readback')
        require(not row['zero_fill'] or payload == bytes(len(payload)), 'nonzero-bss')
        expected_code[start - CODE:end - CODE] = payload
    require(found == set(manifest['components']) == components, 'incomplete-components')
    if rx_publish:
        rows = [r for r in manifest['sections'] if r['component'] == 'rx-publish']
        require(len(rows) == 1, 'wrong-rx-publish-section')
        row, entry = rows[0], RX_PUBLISH_ENTRY
        require((row['section'], row['start'], row['end'], row['flags']) ==
                ('.rx_publish', entry, entry + 16, 6) and row['zero_fill'] is False, 'wrong-rx-publish-section')
        require(any(s['component'] == 'order' and s['section'] == '.text' and s['flags'] == 6 and s['end'] == entry
                    for s in manifest['sections']), 'wrong-rx-publish-placement')
        require(code[entry-CODE:entry-CODE+16] == rx_publish_body(), 'rx-publish-readback')
    if cdm4:
        rows = [r for r in manifest['sections'] if r['component'] == 'cdm4']
        if pair_hashes not in (CDM4_V1_PAIR, CDM4_V2_PAIR):
            index = [row for row in rows if row['section'] == '.cdm4_index']
            require(len(index) == 1 and index[0]['start'] == CDM4_INDEX and
                    index[0]['end'] == CDM4_INDEX + CDM4_INDEX_BYTES == CODE + len(code) and
                    index[0]['flags'] == 3 and index[0]['zero_fill'] is True, 'wrong-cdm4-index')
            rows.remove(index[0])
        limit = CDM4_ENTRY + 4096
        if pair_hashes not in (CDM4_V1_PAIR, CDM4_V2_PAIR, CDM4_V3_PAIR):
            submit = [r for r in rows if r['section'] == '.cdm4_submit']
            require(len(submit) == 1 and submit[0]['start'] == CDM4_SUBMIT and
                    submit[0]['end'] <= limit and submit[0]['flags'] == 6 and
                    submit[0]['zero_fill'] is False, 'wrong-cdm4-submit')
            for pc, rd in CDM4_SUBMIT_CALLS:
                require(code[pc-CODE:pc-CODE+4] == jal(pc, CDM4_SUBMIT, rd), 'wrong-cdm4-submit-call')
            rows.remove(submit[0])
            limit = CDM4_SUBMIT
        require(len(rows) == 1 and rows[0]['section'] == '.cdm4' and rows[0]['flags'] == 6 and
                rows[0]['start'] == CDM4_ENTRY and rows[0]['end'] <= limit and
                rows[0]['zero_fill'] is False, 'wrong-cdm4-section')
    page = CODE + 0x53000
    state = [row for row in manifest['sections'] if overlaps((row['start'], row['end']), (page, page + 4096))]
    if not previous:
        require(len(state) == 1 and state[0]['component'] == 'txdone' and state[0]['section'] == '.txdone_return_state'
                and state[0]['flags'] == 3 and state[0]['zero_fill'] and state[0]['start'] == page
                and state[0]['end'] == page + 12, 'wrong-txdone-return-state')
    bss = [row for row in manifest['sections'] if row['component'] == 'rro-wire' and row['zero_fill']]
    require(len(bss) == 1 and bss[0]['end'] - bss[0]['start'] == RRO_SESSION_BYTES and
            binding['session_address'] == bss[0]['start'], 'rro-bss-layout')
    for veneer, target in (('mailbox_veneer', 'mailbox_target'),
                           ('cold_ready_veneer', 'cold_ready_target')):
        site, destination = binding[veneer], binding[target]
        require(isinstance(destination, int) and any(
            row['component'] == 'rro-wire' and row['flags'] & 4 and
            row['start'] <= destination < row['end'] for row in manifest['sections']),
            'rro-target-section')
        require(any(row['component'] == 'rro-wire' and row['flags'] & 4 and
                    row['start'] <= site < site + 4 <= row['end'] for row in manifest['sections']),
                'rro-veneer-section')
        require(code[site - CODE:site - CODE + 4] == jal(site, destination),
                'rro-veneer-readback')
    require(code == expected_code and len(code) == max(row['end'] for row in manifest['sections']) - CODE,
            'unaccounted-code')
    expected_data = bytearray(DESCRIPTOR_OFFSET)
    expected_data[:ORIGINAL_DATA_BYTES] = data[:ORIGINAL_DATA_BYTES]
    expected_data[STARTUP_ADDRESS - SRAM:STARTUP_ADDRESS - SRAM + len(STARTUP_BYTES)] = STARTUP_BYTES
    if cdm4:
        start, header = cdm4_header
        expected_data[start - SRAM:start - SRAM + len(header)] = header
    for slot in slots:
        offset = slot['address'] - SRAM
        require(data[offset:offset + slot['bytes']] == bytes(slot['bytes']), 'provisioned-loader-slot')
    require(data[:DESCRIPTOR_OFFSET] == expected_data, 'unaccounted-data')
    require(data[DESCRIPTOR_OFFSET:] == descriptor(code, expected_data), 'loader-descriptor-readback')
    # Check historical identities only after diagnosing actual structural errors.
    if cold_rings:
        require(rx_publish or pair_hashes == TX6_PAIR, 'unrecognized-cold-predecessor')
    else:
        require(pair_hashes in (TX3_PAIR, TX5_PAIR), 'unrecognized-legacy-pair')
