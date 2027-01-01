#!/usr/bin/env python3
"""Raw assembly and byte-readback controls against the actual linked components."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import npu_image as image


class ImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((PAIR / 'manifest.json').read_bytes())
        cls.components = {name: ROOT / path for name, path in cls.manifest['symbol_files'].items()}
        cls.code = (ROOT / '.local/npu-quiescence/firmware/en7581_MT7996_npu_rv32.bin').read_bytes()
        cls.data = (ROOT / '.local/npu-quiescence/firmware/en7581_MT7996_npu_data.bin').read_bytes()
        cls.raw_code, cls.raw_data = [(PAIR / name).read_bytes() for name in ('CODE.bin', 'DATA.bin')]

    def arguments(self):
        m = deepcopy(self.manifest)
        return dict(code=self.code, data=self.data, components=self.components.copy(), patches=m['hooks'],
                    edits=m['edits'], initializers=m['initializers'], loader_slots=m['loader_slots'])

    def rejected(self, reason, **changes):
        args = self.arguments() | changes
        with self.assertRaisesRegex(ValueError, '^' + reason + '$'):
            image.assemble(**args)

    def mutated_elf(self, component, mutate, reason, *, assemble=False):
        original = self.components[component]
        binary, payload = image.elf(original), bytearray(original.read_bytes())
        mutate(binary, payload)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'mutant.elf'
            path.write_bytes(payload)
            if assemble:
                self.rejected(reason, components=self.components | {component: path})
            else:
                with self.assertRaisesRegex(ValueError, '^' + reason + '$'):
                    image.elf(path)

    def test_exact_pair_and_nobits(self):
        code, data, manifest = image.assemble(**self.arguments())
        self.assertEqual((code, data), (self.raw_code, self.raw_data))
        image.validate(code, data, manifest)
        bss = [row for row in manifest['sections'] if row['zero_fill']]
        expected = {'base': 412, 'allocator': 4, 'cold-pages': 1172, 'cold-packets': 2120,
                          'cold-tx': 164, 'cold-descriptor': 6264, 'cold-tx-buffer': 213768,
                          'cold-rx-event': 696, 'cold-txdone': 23080, 'cold-rx-pcie': 732,
                          'cold-pcie-tail': 936, 'cold-inode': 5032,
                    'rro-wire': image.RRO_SESSION_BYTES}
        if (image.sha(code),image.sha(data)) != image.TX3_PAIR:
            expected['txdone'] = 12
        if 'cdm4' in self.components:
            expected['cdm4'] = image.CDM4_INDEX_BYTES
        self.assertEqual(len(bss),len(expected))
        self.assertEqual({row['component']: row['end'] - row['start'] for row in bss},expected)
        for row in bss:
            self.assertEqual(code[row['start'] - image.CODE:row['end'] - image.CODE], bytes(row['end'] - row['start']))

    def test_desc10_metadata_branches_enrolled(self):
        hooks = {row['site']: row for row in self.manifest['hooks']}
        symbols = image.symbols(self.components['cold-txdone'])
        for offset in (0xb45e, 0xb46a, 0xb530, 0xb53c):
            site = image.CODE + offset
            name = 'npu_emulation_desc10_' + format(offset, 'x')
            self.assertEqual((hooks[site]['component'], hooks[site]['symbol']), ('cold-txdone', name))
            target = symbols[name + '_store'] - image.CODE
            self.assertEqual(self.raw_code[target:target + 4], self.code[offset:offset + 4])
        remaining = [row for row in self.arguments()['patches']
                     if row['site'] not in (image.CODE + 0xb45e, image.CODE + 0xb46a)]
        self.rejected('incomplete-hook-set', patches=remaining)

    def test_repeat_build(self):
        if COMPARE is None:
            self.skipTest('No second build supplied')
        manifest = json.loads((COMPARE / 'manifest.json').read_bytes())
        code, data = [(COMPARE / name).read_bytes() for name in ('CODE.bin', 'DATA.bin')]
        image.validate(code, data, manifest)
        self.assertEqual((code, data), (self.raw_code, self.raw_data))
        self.assertEqual(manifest['inputs'], self.manifest['inputs'])

    def test_rx_pcie_original_store_and_hooks(self):
        hooks = {row['site']: row for row in self.manifest['hooks']}
        for offset, name in ((0xba88, 'npu_emulation_rx_pcie_ba88'),):
            self.assertEqual((hooks[image.CODE + offset]['component'], hooks[image.CODE + offset]['symbol']),
                             ('cold-rx-pcie', name))
        symbols = image.symbols(self.components['cold-rx-pcie'])
        address = symbols['npu_emulation_rx_pcie_ba88_store'] - image.CODE
        self.assertEqual(self.raw_code[address:address + 4], self.code[0xba88:0xba8c])
        remaining = [row for row in self.arguments()['patches'] if row['site'] != image.CODE + 0xba88]
        self.rejected('incomplete-hook-set', patches=remaining)

    def test_pcie_tail_original_stores_and_predecessor_link(self):
        import pcie_tail_wire_native as tail
        hooks = {row['site']: row for row in self.manifest['hooks']}
        symbols = image.symbols(self.components['cold-pcie-tail'])
        for site, name in tail.SITES.items():
            self.assertEqual((hooks[site]['component'], hooks[site]['symbol']), ('cold-pcie-tail', name))
        predecessor = image.symbols(self.components['cold-rx-pcie'])['npu_emulation_rx_pcie_callback']
        self.assertEqual(symbols['npu_emulation_rx_pcie_callback'], predecessor)
        done = image.symbols(self.components['cold-txdone'])
        self.assertEqual(symbols['npu_cold_txdone_live'], done['npu_cold_txdone_live'])
        self.assertNotEqual(predecessor, image.CODE + 0xfdc4)
        decoder = image.Cs(image.CS_ARCH_RISCV, image.CS_MODE_RISCV32 | image.CS_MODE_RISCVC)
        for offset in tail.STORES:
            site = image.CODE + offset
            width = tail.WIDTHS.get(site, 4)
            first = next(decoder.disasm(self.code[offset:offset + width], site))
            target = symbols['npu_emulation_pcie_tail_' + format(offset, 'x') + '_store'] - image.CODE
            self.assertEqual(self.raw_code[target:target + first.size], self.code[offset:offset + first.size])
            self.assertEqual(len(bytes.fromhex(hooks[site]['before'])), width)
        remaining = [row for row in self.arguments()['patches'] if row['site'] != image.CODE + tail.STORES[-1]]
        self.rejected('incomplete-hook-set', patches=remaining)

    def test_inode_original_wrapper_and_all_store_sites(self):
        import inode_wire_native as inode
        hooks = {row['site']: row for row in self.manifest['hooks']}
        symbols = image.symbols(self.components['cold-inode'])
        for site, name in inode.SITES.items():
            self.assertEqual((hooks[site]['component'], hooks[site]['symbol']), ('cold-inode', name))
        callback = symbols['npu_original_inode_callback']
        offset = callback - image.CODE
        self.assertEqual(self.raw_code[offset:offset + 8], self.code[0xfc2c:0xfc30] + image.jal(callback + 4, image.CODE + 0xfc30))
        self.assertEqual(self.raw_code[0xfc30:0xfc4a], self.code[0xfc30:0xfc4a])
        for site in inode.STORES:
            target = symbols['npu_emulation_inode_' + format(site, 'x') + '_store'] - image.CODE
            self.assertEqual(self.raw_code[target:target + 4], self.code[site:site + 4])
        remaining = [row for row in self.arguments()['patches'] if row['site'] != image.CODE + inode.STORES[-1]]
        self.rejected('incomplete-hook-set', patches=remaining)

    def test_original_identity(self):
        self.rejected('wrong-original-pair', code=b'\x00' + self.code[1:])
        self.rejected('wrong-original-pair', data=self.data[:-1])

    def test_exact_sites_not_only_count(self):
        hooks = self.arguments()['patches']
        self.rejected('incomplete-hook-set', patches=hooks[:-1])
        hooks[-1]['site'] = hooks[0]['site']
        self.rejected('incomplete-hook-set', patches=hooks)
        hooks[-1]['site'] = image.CODE + 0x100
        self.rejected('incomplete-hook-set', patches=hooks)

    def test_missing_component(self):
        parts = self.components.copy()
        parts.pop('cold-packets')
        self.rejected('incomplete-components', components=parts)
        parts = self.components.copy()
        parts.pop('rro-wire')
        self.rejected('incomplete-components', components=parts)

    def test_rro_veneer_and_retained_bss(self):
        binding = self.manifest['rro_binding']
        symbols = image.symbols(self.components['rro-wire'])
        pins = image.sha(self.raw_code), image.sha(self.raw_data)
        predecessors = {image.TX3_PAIR: 168, image.TX5_PAIR: 171, image.TX6_PAIR: 172}
        count = predecessors.get(pins, 174 if 'cdm4' in self.components else 173)
        self.assertEqual((image.PAIR_VERSION, len(self.raw_data), len(self.manifest['hooks'])), (2, 0x6480, count))
        self.assertEqual(self.manifest['profile'] == image.RX_PUBLISH_PROFILE, count in (173, 174))
        for veneer, target, name in (
                ('mailbox_veneer', 'mailbox_target', 'npu_emulation_rro_mailbox'),
                ('cold_ready_veneer', 'cold_ready_target', 'npu_emulation_rro_cold_ready')):
            self.assertEqual(binding[target], symbols[name])
            site = binding[veneer]
            self.assertEqual(self.raw_code[site - image.CODE:site - image.CODE + 4],
                             image.jal(site, binding[target]))
        bss = next(row for row in self.manifest['sections']
                   if row['component'] == 'rro-wire' and row['zero_fill'])
        self.assertEqual((bss['start'], bss['end'] - bss['start']),
                         (binding['session_address'], image.RRO_SESSION_BYTES))
        self.assertEqual(symbols['npu_emulation_rro_session_state'], bss['start'])

    def test_cdm4_contract(self):
        if 'cdm4' not in self.components:
            self.assertFalse(any(h['site'] == image.CDM4_SITE for h in self.manifest['hooks']))
            self.assertEqual(self.raw_data[0x4754:0x6000], bytes(0x18ac))
            return
        args = self.arguments()
        self.assertEqual(self.code[0x9eb6:0x9eba], image.jal(image.CDM4_SITE, image.CODE + 0xf1ea, 1))
        self.assertEqual(self.raw_data[0x4800:0x6000], bytes(0x1800))
        self.assertEqual(self.raw_data[0x4754:0x4758], bytes(4))
        self.assertEqual(self.raw_data[0x4758:0x4768], image.CDM4_BYTES)
        self.assertEqual(self.raw_data[0x4768:0x4800], bytes(0x98))
        self.rejected('wrong-cdm4-header', initializers=args['initializers'][:1])
        stale = deepcopy(args['initializers'])
        for address, header in (image.CDM4_V1_HEADER, image.CDM4_V2_HEADER, image.CDM4_V3_HEADER):
            stale[1].update(address=address, bytes=header.hex())
            self.rejected('wrong-cdm4-header', initializers=stale)
        submit = next(s for s in self.manifest['sections'] if s['section'] == '.cdm4_submit')
        self.assertEqual(submit['start'], image.CDM4_SUBMIT)
        mutant = deepcopy(self.manifest)
        next(s for s in mutant['sections'] if s['section'] == '.cdm4_submit')['flags'] = 3
        with self.assertRaisesRegex(ValueError, '^wrong-cdm4-submit$'):
            image.validate(self.raw_code, self.raw_data, mutant)
        for site, rd in image.CDM4_SUBMIT_CALLS:
            mutant = deepcopy(self.manifest)
            body = next(row for row in mutant['sections'] if row['section'] == '.cdm4')
            code = bytearray(self.raw_code)
            offset = site - image.CODE
            code[offset:offset+4] = image.jal(site, image.CDM4_SUBMIT, 1-rd)
            body['sha256'] = image.sha(code[body['start']-image.CODE:body['end']-image.CODE])
            mutant['code']['sha256'] = image.sha(code)
            with self.assertRaisesRegex(ValueError, '^wrong-cdm4-submit-call$'):
                image.validate(bytes(code), self.raw_data, mutant)
        for field, value in (('flags', 7), ('zero_fill', False), ('section', '.bss')):
            mutant = deepcopy(self.manifest)
            index = next(s for s in mutant['sections'] if s['section'] == '.cdm4_index')
            index[field] = value
            with self.assertRaisesRegex(ValueError, '^wrong-cdm4-index$'):
                image.validate(self.raw_code, self.raw_data, mutant)
        for offset in (image.CDM4_INDEX - image.CODE, len(self.raw_code) - 1):
            data = bytearray(self.raw_code)
            data[offset] = 1
            mutant = deepcopy(self.manifest)
            index = next(s for s in mutant['sections'] if s['section'] == '.cdm4_index')
            index['sha256'] = image.sha(data[-image.CDM4_INDEX_BYTES:])
            mutant['code']['sha256'] = image.sha(data)
            with self.assertRaisesRegex(ValueError, '^nonzero-bss$'):
                image.validate(bytes(data), self.raw_data, mutant)
        hooks = args['patches']
        self.rejected('incomplete-hook-set', patches=[h for h in hooks if h['site'] != image.CDM4_SITE])
        next(h for h in hooks if h['site'] == image.CDM4_SITE)['target'] += 2
        self.rejected('wrong-cdm4-hook', patches=hooks)
        for offset in (0x4754, 0x4768, 0x4780, 0x47ff):
            m = deepcopy(self.manifest)
            payload = bytearray(self.raw_data)
            payload[offset] = 1
            m['data']['sha256'] = image.sha(payload)
            with self.assertRaisesRegex(ValueError, 'unaccounted-data'):
                image.validate(self.raw_code, bytes(payload), m)

    def test_rx_publish_symbol_owns_actual_executable_bytes(self):
        if self.manifest['profile'] != image.RX_PUBLISH_PROFILE:
            self.assertNotIn('rx-publish',self.components)
            return
        name='rx-publish';e=image.elf(self.components[name]);off=image.RX_PUBLISH_ENTRY-image.CODE
        image.check_rx_publish_elf(e,self.raw_code[off:off+16])
        def field(where,value):
            def mutate(elf,raw):
                sec=elf.get_section_index('.rx_publish')
                struct.pack_into('<I',raw,elf['e_shoff']+sec*elf['e_shentsize']+where,value)
            return mutate
        def symbol_section(elf,raw):
            syms=elf.get_section_by_name('.symtab')
            i,=[i for i,s in enumerate(syms.iter_symbols()) if s.name==image.RX_PUBLISH_SYMBOL]
            struct.pack_into('<H',raw,syms['sh_offset']+i*syms['sh_entsize']+14,elf.get_section_index('.symtab'))
        def wrong_body(elf,raw):
            pos=elf.get_section_by_name('.rx_publish')['sh_offset']+2
            raw[pos:pos+4]=bytes.fromhex('13000000')
        for bad in (field(8,7),field(12,image.RX_PUBLISH_ENTRY+4),symbol_section):
            self.mutated_elf(name,bad,'wrong-rx-publish-elf-section',assemble=True)
        self.mutated_elf(name,wrong_body,'wrong-rx-publish-elf-bytes',assemble=True)

    def test_cold_ring_entry_matches_linked_target(self):
        hook = [r for r in self.manifest['hooks'] if r['site'] == image.COLD_RING_CALL]
        pins = image.sha(self.raw_code), image.sha(self.raw_data)
        if pins in (image.TX3_PAIR,image.TX5_PAIR):
            self.assertEqual(hook, [])
            self.assertNotIn('cold-rings',self.components)
            return
        p, = hook
        addr = image.symbols(self.components['cold-rings'])['w1700k_cold_ring_gate']
        self.assertEqual((p['target'],p['before'],p['rd'],addr), (image.COLD_RING_ENTRY,'ef10804b',1,image.COLD_RING_ENTRY))
        off = image.COLD_RING_CALL-image.CODE
        self.assertEqual(self.raw_code[off:off+4],image.jal(image.COLD_RING_CALL,addr,1))

    def test_manifest_cannot_downgrade_or_reseal_legacy(self):
        m = deepcopy(self.manifest)
        if 'cold-rings' in m['components']:
            del m['components']['cold-rings']
            m['hooks'] = [p for p in m['hooks'] if p['site'] != image.COLD_RING_CALL]
            with self.assertRaisesRegex(ValueError, '^incomplete-hook-set$'):
                image.validate(self.raw_code, self.raw_data, m)
            return
        code, data = bytearray(self.raw_code), bytearray(self.raw_data)
        section = next(r for r in m['sections'] if r['component'] == 'bridge' and r['flags'] & 4)
        start, end = section['start'] - image.CODE, section['end'] - image.CODE
        code[end-1] ^= 1
        section['sha256'] = image.sha(code[start:end])
        m['code']['sha256'] = image.sha(code)
        data[image.DESCRIPTOR_OFFSET:] = image.descriptor(code, data[:image.DESCRIPTOR_OFFSET])
        m['data']['sha256'] = image.sha(data)
        with self.assertRaisesRegex(ValueError, '^unrecognized-legacy-pair$'):
            image.validate(bytes(code), bytes(data), m)

    def test_rro_binding_readback_controls(self):
        binding = self.manifest['rro_binding']
        m = deepcopy(self.manifest)
        m['rro_binding']['mailbox_veneer'] += 4
        with self.assertRaisesRegex(ValueError, '^rro-binding$'):
            image.validate(self.raw_code, self.raw_data, m)
        for address, reason in ((binding['mailbox_veneer'], 'rro-veneer-readback'),
                                (binding['session_address'], 'nonzero-bss')):
            changed = bytearray(self.raw_code)
            changed[address - image.CODE] ^= 1
            m = deepcopy(self.manifest)
            m['code']['sha256'] = image.sha(changed)
            row = next(row for row in m['sections'] if row['start'] <= address < row['end'])
            row['sha256'] = image.sha(changed[row['start'] - image.CODE:row['end'] - image.CODE])
            with self.assertRaisesRegex(ValueError, '^' + reason + '$'):
                image.validate(bytes(changed), self.raw_data, m)

    def test_hook_preimage_and_width(self):
        hooks = self.arguments()['patches']
        hooks[0]['before'] = '01000100'
        self.rejected('hook-preimage', patches=hooks)
        hooks = self.arguments()['patches']
        getter = next(row for row in hooks if row['site'] == image.CODE + 0x4d80)
        getter['before'] = getter['before'][:8]
        self.rejected('hook-width', patches=hooks)
        with self.assertRaisesRegex(ValueError, 'split-instruction'):
            image.boundary(bytes.fromhex('1300'), image.CODE)

    def test_symbol_target_and_register(self):
        hooks = self.arguments()['patches']
        hooks[0]['target'] += 2
        self.rejected('wrong-hook-symbol', patches=hooks)
        hooks = self.arguments()['patches']
        hooks[0]['rd'] = 1
        self.rejected('hook-link-register', patches=hooks)
        hooks = self.arguments()['patches']
        skip = next(row for row in hooks if row['site'] == image.CODE + 0x52d4)
        skip['target'] += 2
        self.rejected('wrong-native-continuation', patches=hooks)

    def test_hook_encoding_and_jump_range(self):
        hooks = self.arguments()['patches']
        hooks[0]['after'] = '01000100'
        self.rejected('hook-encoding', patches=hooks)
        for target, rd in ((image.CODE + 0x100000, 0), (image.CODE + 1, 0), (image.CODE + 4, 2)):
            with self.assertRaisesRegex(ValueError, 'jal-range'):
                image.jal(image.CODE, target, rd)
        image.boundary(image.jal(image.CODE, image.CODE - 0x100000), image.CODE)

    def test_nonexecuting_target(self):
        hooks = self.arguments()['patches']
        hooks[0].update(component='cold-packets', symbol='npu_emulation_packet_state',
                        target=image.symbols(self.components['cold-packets'])['npu_emulation_packet_state'])
        self.rejected('nonexecuting-target', patches=hooks)

    def test_fixed_data_layout(self):
        self.rejected('wrong-data-edit', edits=[])
        self.rejected('wrong-startup-initializer', initializers=[])
        slots = self.arguments()['loader_slots']
        slots[0]['address'] += 4
        self.rejected('wrong-loader-slots', loader_slots=slots)

    def test_elf_machine_and_link(self):
        self.mutated_elf('base', lambda e, b: struct.pack_into('<H', b, 18, 40), 'wrong-elf-machine')
        self.mutated_elf('base', lambda e, b: struct.pack_into('<H', b, 16, 1), 'unlinked-elf')

    def test_elf_undefined_and_relocations(self):
        def undefined(elf, payload):
            table = elf.get_section_by_name('.symtab')
            index = next(i for i, symbol in enumerate(table.iter_symbols()) if symbol.name == 'npu_barrier_fail')
            struct.pack_into('<H', payload, table['sh_offset'] + index * table['sh_entsize'] + 14, 0)
        self.mutated_elf('base', undefined, 'undefined-symbols')
        def relocation(elf, payload):
            index = next(i for i, section in enumerate(elf.iter_sections()) if section.name == '.comment')
            offset = elf['e_shoff'] + index * elf['e_shentsize']
            struct.pack_into('<I', payload, offset + 4, 9)
            struct.pack_into('<I', payload, offset + 20, 8)
            struct.pack_into('<I', payload, offset + 36, 8)
        self.mutated_elf('base', relocation, 'unresolved-relocations')

    def test_allocated_section_overlap_and_aperture(self):
        def moved(address):
            def mutate(elf, payload):
                index = next(i for i, section in enumerate(elf.iter_sections()) if section.name == '.text')
                struct.pack_into('<I', payload, elf['e_shoff'] + index * elf['e_shentsize'] + 12, address)
            return mutate
        base = next(row['start'] for row in self.manifest['sections'] if row['component'] == 'base' and row['flags'] & 4)
        self.mutated_elf('order', moved(base), 'section-overlap', assemble=True)
        self.mutated_elf('order', moved(image.CODE + image.CODE_LIMIT), 'section-aperture', assemble=True)

    def test_byte_readback_controls(self):
        for name in ('code', 'data'):
            m = deepcopy(self.manifest)
            m[name]['sha256'] = '0' * 64
            with self.assertRaisesRegex(ValueError, 'image-digest'):
                image.validate(self.raw_code, self.raw_data, m)
        controls = [('code', 0x20000, 'unaccounted-code'), ('data', 0x5000, 'unaccounted-data'),
                    ('data', 0x63a0, 'provisioned-loader-slot')]
        bss = next(row for row in self.manifest['sections'] if row['zero_fill'])
        controls.append(('code', bss['start'] - image.CODE, 'nonzero-bss'))
        for name, offset, reason in controls:
            m = deepcopy(self.manifest)
            value = bytearray(self.raw_code if name == 'code' else self.raw_data)
            value[offset] ^= 1
            m[name]['sha256'] = image.sha(value)
            for row in m['sections']:
                if name == 'code' and row['start'] - image.CODE <= offset < row['end'] - image.CODE:
                    row['sha256'] = image.sha(value[row['start'] - image.CODE:row['end'] - image.CODE])
            code, data = (bytes(value), self.raw_data) if name == 'code' else (self.raw_code, bytes(value))
            with self.assertRaisesRegex(ValueError, '^' + reason + '$'):
                image.validate(code, data, m)

    def test_profile_and_changed_native_prefix(self):
        for name, value, reason in (('profile', 'generic', 'wrong-profile'),
                                    ('loader_provisioned', True, 'unsupported-acceptance-claim')):
            m = deepcopy(self.manifest)
            m[name] = value
            with self.assertRaisesRegex(ValueError, reason):
                image.validate(self.raw_code, self.raw_data, m)
        for offset, reason in ((0, 'original-prefix-readback'), (0x74, 'hook-readback')):
            value = bytearray(self.raw_code)
            value[offset] ^= 1
            m = deepcopy(self.manifest)
            m['code']['sha256'] = image.sha(value)
            with self.assertRaisesRegex(ValueError, reason):
                image.validate(bytes(value), self.raw_data, m)

    def test_loader_descriptor_and_tag(self):
        self.assertEqual(self.raw_code[image.CODE_TAG_OFFSET:image.CODE_TAG_OFFSET + 32], image.CODE_TAG)
        self.assertEqual(self.raw_data[image.DESCRIPTOR_OFFSET:], image.descriptor(self.raw_code, self.raw_data[:image.DESCRIPTOR_OFFSET]))
        for name, offset, reason in (('code', image.CODE_TAG_OFFSET, 'code-tag-readback'),
                                    ('data', image.DESCRIPTOR_OFFSET, 'loader-descriptor-readback'),
                                    ('data', image.DESCRIPTOR_OFFSET + 64, 'loader-descriptor-readback'),
                                    ('data', image.DESCRIPTOR_OFFSET + 96, 'loader-descriptor-readback')):
            m = deepcopy(self.manifest)
            value = bytearray(self.raw_code if name == 'code' else self.raw_data)
            value[offset] ^= 1
            m[name]['sha256'] = image.sha(value)
            code, data = (bytes(value), self.raw_data) if name == 'code' else (self.raw_code, bytes(value))
            with self.assertRaisesRegex(ValueError, reason):
                image.validate(code, data, m)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--pair', type=Path, required=True)
    parser.add_argument('--compare', type=Path)
    parser.add_argument('--report', type=Path)
    args, remaining = parser.parse_known_args()
    PAIR = args.pair.resolve()
    COMPARE = args.compare.resolve() if args.compare else None
    if args.report:
        assert args.report.resolve().is_relative_to(ROOT / '.local') and not args.report.exists()
    result = unittest.main(argv=[sys.argv[0], *remaining], exit=False).result
    if args.report:
        receipt = dict(passed=result.wasSuccessful(), test_groups=result.testsRun, skipped=len(result.skipped),
                       repeat_build=COMPARE is not None, failures=len(result.failures), errors=len(result.errors),
                       source_inputs={str(path.relative_to(ROOT)): image.sha(path.read_bytes())
                                      for path in (Path(__file__), ROOT / 'tools/npu_image.py')},
                       pairs={str(path.relative_to(ROOT)): {
                           name: image.sha((path / name).read_bytes()) for name in ('CODE.bin', 'DATA.bin', 'manifest.json')}
                           for path in (PAIR, COMPARE) if path is not None})
        args.report.write_text(json.dumps(receipt, indent=2) + '\n')
    sys.exit(0 if result.wasSuccessful() else 1)
