#!/usr/bin/env python3
"""Executable verifier tests using inert synthetic ELF and raw snapshots only."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import npu_image as image
import verify_reader_delta as audit

SITE, ENTRY = 0x8400C284, 0x84054400
HOOK, PLACE = SITE - image.CODE, ENTRY - image.CODE
JUMP = bytes.fromhex('6f80c417')
BODY = bytes.fromhex('67800000 730025fc 8280 78')  # entry ret; discard stub; odd rodata byte
OFF = image.DESCRIPTOR_OFFSET
OLDER = ((0x8400F8BE, 0x8405403C, '011106ce'), (0x8400AC30, 0x84054200, '797122d4'))
ABSOLUTES = (('rxr_enqueue', 0x8400AC30), ('rxr_release', 0x84004D0E), ('rxr_diagnostic', 0x840048F4))


def elf_fixture(body=BODY, discard_size=6):
    """Minimal test-only ELF32 with a section and symbol table. Never executed."""
    def strings(names):
        blob, offsets = b'\0', {}
        for name in names:
            offsets[name] = len(blob)
            blob += name.encode('ascii') + b'\0'
        return blob, offsets

    symbols = [('w1700k_rx_read', ENTRY, 4, 0x12, 1), ('rxr_discard', ENTRY + 4, discard_size, 0x12, 1)]
    symbols += [(name, value, 0, 0x10, 0xfff1) for name, value in ABSOLUTES]
    names, no = strings(name for name, *_ in symbols)
    syms = bytes(16) + b''.join(struct.pack('<IIIBBH', no[n], a, size, info, 0, idx)
                               for n, a, size, info, idx in symbols)
    shnames, sn = strings(('.rx_reader', '.symtab', '.strtab', '.shstrtab'))
    blob, headers = bytearray(52 + 32), [bytes(40)]

    def section(name, data, kind, flags=0, addr=0, link=0, info=0, align=1, entsize=0):
        blob.extend(bytes(-len(blob) % align))
        off = len(blob)
        blob.extend(data)
        headers.append(struct.pack('<10I', sn[name], kind, flags, addr, off, len(data), link, info, align, entsize))
        return off

    text = section('.rx_reader', body, 1, 6, ENTRY, align=4)
    symtab = section('.symtab', syms, 2, link=3, info=1, align=4, entsize=16)
    section('.strtab', names, 3)
    section('.shstrtab', shnames, 3)
    blob.extend(bytes(-len(blob) % 4))
    shoff = len(blob)
    blob.extend(b''.join(headers))
    struct.pack_into('<16sHHIIIIIHHHHHH', blob, 0, b'\x7fELF\x01\x01\x01' + bytes(9),
                     2, 243, 1, ENTRY, 52, shoff, 1, 52, 32, 1, 40, len(headers), 4)
    struct.pack_into('<8I', blob, 52, 1, text, ENTRY, ENTRY, len(body), len(body), 5, 4)
    return bytes(blob), shoff, symtab


def raw(code, payload):
    code, payload = bytes(code), bytes(payload)
    return code, payload + image.descriptor(code, payload)


def replace_code(pair, offset, replacement):
    x, y = pair
    return raw(x[:offset] + replacement + x[offset + len(replacement):], y[:OFF])


def fixture_child(parent, body=BODY):
    return replace_code(replace_code(parent, HOOK, JUMP), PLACE, body)


def pin(pair):
    # Unit-test seam only. The public verifier/CLI do not accept a pin override.
    return patch.object(audit, 'INGRESS_SHA256', tuple(map(image.sha, pair)))


class DeltaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(TemporaryDirectory()))
        self.elf = self.tmp / 'reader.elf'
        self.native, self.shoff, self.symtab = elf_fixture()
        self.elf.write_bytes(self.native)
        code, payload = bytearray(PLACE + 0x2100), bytearray(OFF)
        tag = image.CODE_TAG_OFFSET
        code[tag:tag + len(image.CODE_TAG)] = image.CODE_TAG
        code[HOOK:HOOK + 4] = bytes.fromhex('01000100')  # two complete RV32C instructions
        payload[0x124] = 0x5a
        for site, body, _ in OLDER:
            offset = site - image.CODE
            code[offset:offset + 4] = image.jal(site, body)
            offset = body - image.CODE
            code[offset:offset + 4] = bytes.fromhex('67800000')
        self.parent = raw(code, payload)
        self.child = fixture_child(self.parent)
        self.manifest = {'memory_layout': {'occupied': [{'start': ENTRY - 4, 'end': ENTRY},
                                                        {'start': ENTRY + len(BODY), 'end': ENTRY + len(BODY) + 4}]}}

    def check(self, *, parent=None, child=None, manifest=None, locks=None):
        with pin(self.parent if parent is None else parent):
            return audit.verify(self.parent if parent is None else parent, self.child if child is None else child,
                                self.elf, self.manifest if manifest is None else manifest, lock_fingerprints=locks)

    def rejects(self, reason, **changes):
        with self.assertRaisesRegex(audit.Refused, reason):
            self.check(**changes)

    def test_nominal_and_lock_fingerprints(self):
        proof = self.check()
        self.assertEqual(proof['hook']['after'], JUMP.hex())
        self.assertEqual(proof['hook']['displacement'], 0x4817c)
        self.assertEqual(proof['reader']['bytes'], len(BODY))
        self.assertEqual(proof['reader']['discard'], ENTRY + 4)
        self.assertEqual(proof['data_code_digest_offsets'], [0x6440, 0x6460])
        self.assertIsNone(proof['lock_fingerprints'])
        good, bad = audit.TX7_LOCK_SHA256, '0' * 64
        self.assertEqual(self.check(locks=(good, good))['lock_fingerprints'], (good, good))
        for fingerprints in ((good, bad), (bad, bad), (good,)):
            with self.subTest(fingerprints=fingerprints):
                self.rejects('lock fingerprints', locks=fingerprints)

    def test_parent_pin_is_not_optional(self):
        with self.assertRaisesRegex(audit.Refused, 'wrong pinned ingress'):
            audit.verify(self.parent, self.child, self.elf, self.manifest)
        counterfeit = replace_code(self.parent, 0x100, b'\x01')
        with pin(self.parent), self.assertRaisesRegex(audit.Refused, 'wrong pinned ingress'):
            audit.verify(counterfeit, fixture_child(counterfeit), self.elf, self.manifest)

    def test_both_mixed_pairs(self):
        pc, pd = self.parent
        cc, cd = self.child
        self.rejects('child: raw descriptor mismatch', child=(cc, pd))
        self.rejects('child: raw descriptor mismatch', child=(pc, cd))

    def test_hook_and_code_deltas_with_descriptors_recomputed(self):
        self.rejects('not JAL x0', child=self.parent)
        self.rejects('not JAL x0', child=replace_code(self.child, HOOK, image.jal(SITE, ENTRY, rd=1)))
        self.rejects('wrong JAL target', child=replace_code(self.child, HOOK, image.jal(SITE, ENTRY + 2)))
        self.rejects('differ from ELF', child=replace_code(self.child, PLACE + len(BODY) - 1, b'\x79'))
        for offset in (0x100, HOOK + 4, PLACE - 1, PLACE + len(BODY)):
            with self.subTest(offset=offset):
                self.rejects('unaccounted CODE', child=replace_code(self.child, offset, b'\x01'))
        for site, body, preimage in OLDER:
            with self.subTest(previous_hook=site):
                self.rejects('unaccounted CODE', child=replace_code(self.child, site - image.CODE, bytes.fromhex(preimage)))
                self.rejects('unaccounted CODE', child=replace_code(self.child, body - image.CODE, b'\x66'))

    def test_raw_data_and_file_extents(self):
        code, data = self.child
        for candidate_code in (code + b'\0', code[:-1]):
            self.rejects('CODE extent', child=raw(candidate_code, data[:OFF]))
        for candidate_data in (data + b'\0', data[:-1]):
            self.rejects('DATA length', child=(code, candidate_data))
        for byte in (0, 64, 96):  # descriptor header, CODE hash, payload hash
            altered = bytearray(data)
            altered[OFF + byte] ^= 1
            self.rejects('raw descriptor mismatch', child=(code, bytes(altered)))
        payload = bytearray(data[:OFF])
        payload[0x124] ^= 1
        self.rejects('unaccounted DATA', child=raw(code, payload))
        for address, width in image.LOADER_SLOTS.items():
            for side, (c, d) in (('parent', self.parent), ('child', self.child)):
                payload = bytearray(d[:OFF])
                payload[address - image.SRAM + width - 1] = 1
                self.rejects(f'{side}: provisioned loader slot', **{side: raw(c, payload)})

    def test_zero_unoccupied_and_hook_boundary(self):
        occupied = {'start': ENTRY + len(BODY) - 1, 'end': ENTRY + len(BODY)}
        self.rejects('occupied reader placement', manifest={'memory_layout': {'occupied': [occupied]}})
        self.rejects('occupied reader placement', manifest={**self.manifest, 'sections': [occupied]})
        self.rejects('lacks memory_layout.occupied', manifest={})
        self.rejects('invalid selected interval', manifest={'memory_layout': {'occupied': [{'start': ENTRY, 'end': ENTRY}]}})
        nonzero = replace_code(self.parent, PLACE + len(BODY) - 1, b'\x01')
        self.rejects('placement is not zero', parent=nonzero)
        split = replace_code(self.parent, HOOK, bytes.fromhex('01001300'))
        self.rejects('split-instruction', parent=split)

    def test_elf_headers_sections_and_symbols(self):
        section, syms = self.shoff + 40, self.symtab
        cases = [
            ('H', 18, 62, 'wrong-elf-machine'), ('B', 4, 2, 'reader ELF'), ('B', 5, 2, 'reader ELF'),
            ('H', 16, 1, 'unlinked-elf'), ('I', 24, ENTRY + 2, 'wrong reader entry'),
            ('I', self.shoff + 3 * 40 + 8, 2, 'one nonempty allocated section'),
            ('I', section, 0, 'wrong reader section'), ('I', section + 4, 8, 'wrong reader section'),
            ('I', section + 8, 7, 'wrong reader section'), ('I', section + 12, ENTRY + 2, 'wrong reader section'),
            ('I', syms + 16 + 4, ENTRY + 2, 'wrong reader entry'),
            ('I', syms + 16 + 8, 0, 'invalid w1700k_rx_read function'),
            ('I', syms + 32 + 4, ENTRY + 5, 'invalid rxr_discard function'),
            ('H', syms + 48 + 14, 1, 'wrong ABI absolute rxr_enqueue'),
        ]
        cases.extend(('I', syms + 16 * i + 4, address + 2, f'wrong ABI absolute {name}')
                     for i, (name, address) in enumerate(ABSOLUTES, 3))
        for fmt, offset, value, reason in cases:
            with self.subTest(offset=offset, value=value):
                x = bytearray(self.native)
                struct.pack_into('<' + fmt, x, offset, value)
                self.elf.write_bytes(x)
                self.rejects(reason)

    def test_section_extent_and_cache_stub_with_matching_code(self):
        self.elf.write_bytes(elf_fixture(BODY[:-1])[0])
        self.rejects('unaccounted CODE')  # former last byte is now beyond the ELF extent
        body = BODY.ljust(0x2000, b'\0')
        self.elf.write_bytes(elf_fixture(body)[0])
        fitting_manifest = {'memory_layout': {'occupied': []}}
        self.assertEqual(self.check(child=fixture_child(self.parent, body), manifest=fitting_manifest)['reader']['bytes'], 0x2000)
        body += b'\0'
        self.elf.write_bytes(elf_fixture(body)[0])
        self.rejects('wrong reader section extent', child=fixture_child(self.parent, body), manifest=fitting_manifest)
        for bad_stub in (BODY[:4] + bytes.fromhex('13000000') + BODY[8:] + BODY[4:8],
                         BODY[:8] + bytes.fromhex('0100') + BODY[10:]):
            with self.subTest(body=bad_stub.hex()):
                self.elf.write_bytes(elf_fixture(bad_stub)[0])
                self.rejects('wrong cache discard stub', child=fixture_child(self.parent, bad_stub), manifest=fitting_manifest)
        body = BODY[:8] + bytes.fromhex('67800000') + BODY[10:]
        self.elf.write_bytes(elf_fixture(body, discard_size=8)[0])
        self.check(child=fixture_child(self.parent, body), manifest=fitting_manifest)

    def test_cli_uses_raw_files(self):
        parent, child, manifest = self.tmp / 'parent', self.tmp / 'child', self.tmp / 'manifest.json'
        for folder, pair in ((parent, self.parent), (child, self.child)):
            folder.mkdir()
            for filename, contents in zip(('CODE.bin', 'DATA.bin'), pair, strict=True):
                (folder / filename).write_bytes(contents)
        manifest.write_text(json.dumps(self.manifest), encoding='utf-8')
        argv = ['--parent', str(parent), '--child', str(child), '--reader-elf', str(self.elf), '--selected-manifest', str(manifest)]
        with pin(self.parent), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(audit.main(argv), 0)
        self.assertEqual(json.loads(out.getvalue())['child']['code_sha256'], image.sha(self.child[0]))
        (child / 'DATA.bin').write_bytes(self.parent[1])
        with pin(self.parent), redirect_stderr(io.StringIO()) as err:
            self.assertEqual(audit.main(argv), 1)
        self.assertIn('child: raw descriptor mismatch', err.getvalue())


if __name__ == '__main__':
    unittest.main()
