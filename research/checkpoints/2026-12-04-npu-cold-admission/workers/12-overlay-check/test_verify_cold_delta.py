#!/usr/bin/env python3
"""In-memory synthetic mutation tests; --local accepts the checker's file inputs.

The synthetic happy path replaces PRIMARY_ID only inside unittest.mock.patch.
The local-artifact suite never alters that pin and does not write its inputs.
"""
from hashlib import sha256
from io import BytesIO
import argparse
import json
from struct import pack
import sys
import unittest
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
import verify_cold_delta as v

E = 0x84055600
H = dict(w17_first=0x8400d1a0, w17_second=0x8400d1d4, w17_lookup=0x8400fab2,
         w17_diag=0x840048f4, w17_primary_init=0x8400a3bc, w17_aux_init=0x8400981c,
         w17_rx_init=0x84009fc8, w17_rejoin=0x8400e37a)
LOCAL = None


def w(x):
    return pack('<I', x & 0xffffffff)


def h(x):
    return pack('<H', x)


def jal(pc, dest, link=0):
    delta = dest - pc
    assert delta % 2 == 0 and -(1 << 20) <= delta < 1 << 20
    i = delta & 0x1fffff
    return w(0x6f | (link << 7) | ((i & 0x100000) << 11) | ((i & 0x7fe) << 20) |
             ((i & 0x800) << 9) | (i & 0xff000))


def cbnez_a0(d):
    assert d % 2 == 0 and -256 <= d < 256
    return h(0xe101 | ((d & 0x100) << 4) | ((d & 0x18) << 7) | ((d & 0xc0) >> 1) |
             ((d & 6) << 2) | ((d & 0x20) >> 3))


def iword(op, rd, rs, imm, f=0):
    return w(((imm & 0xfff) << 20) | (rs << 15) | (f << 12) | (rd << 7) | op)


def lui(rd, high):
    assert high & 0xfff == 0
    return w(high | (rd << 7) | 0x37)


def store(rs2, rs1, imm, f=2):
    u = imm & 0xfff
    return w(((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (f << 12) | ((u & 31) << 7) | 0x23)


def auipc_jalr(pc, dest, rd, scratch):
    d = dest - pc
    hi = (d + 0x800) & ~0xfff
    return w(hi | (scratch << 7) | 0x17) + iword(0x67, rd, scratch, d - hi)


def replace(data, off, new):
    assert 0 <= off <= len(data) - len(new)
    return data[:off] + new + data[off+len(new):]


def flip(data, off):
    return replace(data, off, bytes((data[off] ^ 1,)))


def bound_code(pair, code):
    return code, replace(pair[1], 0x6440, sha256(code).digest())


def text_patch(pair, elf, pc, new):
    section = ELFFile(BytesIO(elf)).get_section_by_name('.cold_prefix')
    relative = pc - section['sh_addr']
    assert 0 <= relative <= section['sh_size'] - len(new)
    updated = replace(elf, section['sh_offset'] + relative, new)
    return bound_code(pair, replace(pair[0], pc - 0x84000000, new)), updated


def binding_patch(elf, name):
    symtab = ELFFile(BytesIO(elf)).get_section_by_name('.symtab')
    i, = [i for i, s in enumerate(symtab.iter_symbols()) if s.name == name]
    return flip(elf, symtab['sh_offset'] + symtab['sh_entsize'] * i + 4)


def synthetic_text(tail=False):
    out, sites = bytearray(), {}

    def pc():
        return E + len(out)

    def emit(name, bits):
        sites[name] = pc()
        out.extend(bits)

    # Positive variants exercise JAL and compressed JAL, both ABI return forms,
    # a linked AUIPC/JALR helper call, C.LWSP/SWSP and conditional paths.
    emit('bridge_call', h(0x2801) + h(1) if tail else jal(pc(), E+16, 1))
    emit('s0_hi', lui(8, 0x3e903000))
    emit('s0_lo', iword(0x13, 8, 8, 0xfc))
    emit('rejoin', jal(pc(), H['w17_rejoin']))
    emit('prefix', h(0x1141))  # c.addi sp,-16
    emit('save_ra', h(0xc606))  # c.swsp ra,12(sp)
    emit('first', jal(pc(), H['w17_first'], 1))
    emit('second', auipc_jalr(pc(), H['w17_second'], 1, 1))
    for index, (high, low) in enumerate(((0x3e902000, 0x1ec), (0x3e904000, 0x59c))):
        emit(f'lookup_args{index}', lui(10, 0x3e903000) + iword(0x03, 10, 10, 0xfc, 2) +
             iword(0x13, 11, 0, 1) + iword(0x13, 12, 0, index+3))
        emit(f'lookup{index}', jal(pc(), H['w17_lookup'], 1))
        emit(f'write_base{index}', lui(5, high))
        emit(f'write{index}', store(10, 5, low))
        emit(f'branch{index}', cbnez_a0(6))
        emit(f'diag{index}', jal(pc(), H['w17_diag'], 1))
    emit('primary', jal(pc(), H['w17_primary_init'], 1))
    emit('aux', jal(pc(), H['w17_aux_init'], 1))
    if not tail:
        emit('rx', jal(pc(), H['w17_rx_init'], 1))
    emit('restore', h(0x40b2) + h(0x0141))  # c.lwsp ra,12(sp); c.addi sp,16
    emit('end', auipc_jalr(pc(), H['w17_rx_init'], 0, 6) if tail else h(0x8082))
    return bytes(out), sites


def elf32(body, *, extra=False):
    """Construct a small section-based RV32 ELF, without linker or checker glue."""
    names = b'\0.cold_prefix\0.symtab\0.strtab\0.shstrtab\0.extra\0'
    strings, symbols = bytearray(b'\0'), bytearray(16)
    for name, value, size, info, ndx in (
        ('w17_enter', E, 16, 0x12, 1), ('w17_setup_prefix', E+16, len(body)-16, 0x12, 1),
        *((name, value, 0, 0x10, 0xfff1) for name, value in H.items()),
    ):
        symbols.extend(pack('<IIIBBH', len(strings), value, size, info, 0, ndx))
        strings.extend(name.encode() + b'\0')
    raw = bytearray(52)

    def put(data):
        raw.extend(bytes(-len(raw) % 4))
        off = len(raw)
        raw.extend(data)
        return off

    def section(name, kind, flags, addr, contents, link=0, info=0, align=1, entsize=0):
        return pack('<10I', names.index(name.encode() + b'\0'), kind, flags, addr,
                    put(contents), len(contents), link, info, align, entsize)

    sections = [bytes(40), section('.cold_prefix', 1, 6, E, body, align=2),
                section('.symtab', 2, 0, 0, symbols, 3, 1, 4, 16),
                section('.strtab', 3, 0, 0, strings), section('.shstrtab', 3, 0, 0, names)]
    if extra:
        sections.append(section('.extra', 1, 3, E+0x800, w(0), align=4))
    shoff = put(b''.join(sections))
    ident = b'\x7fELF\x01\x01\x01\x00' + bytes(8)
    raw[:52] = pack('<16sHHIIIIIHHHHHH', ident, 2, 243, 1, E, 0, shoff, 1, 52, 0, 0, 40, len(sections), 4)
    return bytes(raw)


def fixture(tail=False):
    c = bytearray(0x57000)
    c[0xe330:0xe336] = h(0x1141) + h(0xc606) + h(0xc422)
    c[0xe336:0xe33a] = jal(0x8400e336, H['w17_first'], 1)
    c[0xe37a:0xe37e] = jal(0x8400e37a, 0x84047000, 1)
    c[0xe37e:0xe38e] = (cbnez_a0(0x68) + h(0x4422) + h(0x40b2) + h(0x4785) +
                       w(0xba8f6717) + store(15, 14, 0x382))
    c[0x3f000:0x3f020] = pack('<8I', 0x32504e57, 2, 32, 0x7996, 0x6400, 128, 1, 0)
    payload = bytes(0x6400)
    d = payload + pack('<16I', 0x32504e57, 2, 128, 0x7996, 1, 0x84000000, len(c), 0x6480,
                       0x3e900000, 0x6300, 0x6380, 20, 0x63a0, 8, 256, 0x6400)
    primary = bytes(c), d + sha256(c).digest() + sha256(payload).digest()
    body, sites = synthetic_text(tail)
    c[0xe336:0xe33a] = jal(0x8400e336, E)
    c[0x55600:0x55600+len(body)] = body
    # An adjacent synthetic reservation exercises the half-open comparison.
    m = dict(memory_layout=dict(occupied=[dict(start=0x84047000, end=0x84048000)]),
             sections=[dict(start=E+len(body), end=E+len(body)+16, zero_fill=True)])
    return primary, bound_code(primary, bytes(c)), elf32(body), json.dumps(m).encode(), sites


def raw_mutations(primary, candidate, end):
    c, d = candidate
    for label, pc, reason in (
        ('prologue', 0x8400e330, 'prologue'), ('post-gate branch', 0x8400e37e, 'post-gate'),
        ('start store', 0x8400e38a, 'post-gate'), ('old helper bytes', 0x8400e33a, 'off-scope CODE'),
        ('wrapper tail', 0x8400e3ee, 'off-scope CODE'), ('left of window', E-1, 'off-scope CODE'),
        ('right of window', end, 'off-scope CODE'), ('last CODE byte', 0x84000000+len(c)-1, 'off-scope CODE'),
        ('raw body only', E, 'does not equal the ELF'),
    ):
        if pc < 0x84000000 + len(c):
            yield label, bound_code(candidate, flip(c, pc-0x84000000)), reason
    for label, pc, dest, link, reason in (
        ('linked detour', 0x8400e336, E, 1, 'expected one JAL x0'),
        ('wrong detour target', 0x8400e336, E+2, 0, 'expected one JAL x0'),
        ('stock e37a', 0x8400e37a, 0x8400f832, 1, 'selected JAL ra'),
        ('e37a no link', 0x8400e37a, 0x84047000, 0, 'selected JAL ra'),
    ):
        yield label, bound_code(candidate, replace(c, pc-0x84000000, jal(pc, dest, link))), reason
    for off in (0x6300, 0x6400, 0x643f, 0x6460, len(d)-1):
        bad = flip(d, off)
        if off < 0x6400:
            bad = replace(bad, 0x6460, sha256(bad[:0x6400]).digest())
        yield f'DATA {off:#x}', (c, bad), 'off-scope DATA'
    yield 'stale code digest', (c, flip(d, 0x6440)), 'embedded CODE digest mismatch'
    yield 'mixed cold CODE / primary DATA', (c, primary[1]), 'embedded CODE digest mismatch'
    yield 'mixed primary CODE / cold DATA', (primary[0], d), 'expected one JAL x0'
    yield 'length change', (c[:-1], d), 'raw extent differs'


class Synthetic(unittest.TestCase):
    def setUp(self):
        self.primary, self.candidate, self.elf, self.manifest, self.sites = fixture()
        self.pin = tuple(sha256(b).hexdigest() for b in self.primary)
        self.map_pin = sha256(self.manifest).hexdigest()

    def check(self, candidate=None, elf=None, manifest=None, *, use_pin=None, primary=None, elf_pin=None):
        with patch.object(v, 'PRIMARY_ID', self.pin):
            return v.verify(self.primary if primary is None else primary,
                            self.candidate if candidate is None else candidate,
                            self.elf if elf is None else elf, self.manifest if manifest is None else manifest,
                            expected_manifest_sha256=self.map_pin if use_pin is None else use_pin,
                            expected_elf_sha256=elf_pin)

    def test_positive_and_production_pin_is_not_configurable(self):
        r = self.check(elf_pin=sha256(self.elf).hexdigest())
        self.assertEqual(r['code_ranges'][0], [0x8400e336, 0x8400e33a])
        self.assertEqual(r['data_code_digest_offsets'], [0x6440, 0x6460])
        self.assertEqual(r['text']['terminal_jal'], self.sites['rejoin'])
        self.assertEqual(r['text']['helper_call_sites']['w17_second'], [self.sites['second']+4])
        self.assertEqual({s['address'] for s in r['text']['global_stores']}, {0x3e9021ec, 0x3e90459c})
        self.assertEqual(r['reservations_checked'], 7)
        with self.assertRaisesRegex(v.Refused, 'wrong exact raw pins'):
            v.verify(self.primary, self.candidate, self.elf, self.manifest, expected_manifest_sha256=self.map_pin)
        altered = bound_code(self.primary, flip(self.primary[0], 0x100))
        with self.assertRaisesRegex(v.Refused, 'wrong exact raw pins'):
            self.check(primary=altered)

    def test_compressed_bridge_and_final_helper_tail(self):
        p, c, elf, m, sites = fixture(tail=True)
        with patch.object(v, 'PRIMARY_ID', tuple(sha256(b).hexdigest() for b in p)):
            r = v.verify(p, c, elf, m, expected_manifest_sha256=sha256(m).hexdigest())
        self.assertEqual(r['text']['helper_tail_sites'], [sites['end'] + 4])

    def test_raw_mutations(self):
        end = self.check()['code_ranges'][1][1]
        for label, pair, why in raw_mutations(self.primary, self.candidate, end):
            with self.subTest(label=label), self.assertRaisesRegex(v.Refused, why):
                self.check(pair)

    def test_zero_fill_is_not_a_substitute_for_reservations(self):
        for key in ('occupied', 'sections'):
            m = json.loads(self.manifest)
            rows = m['memory_layout'][key] if key == 'occupied' else m[key]
            rows.append(dict(start=E+2, end=E+4, zero_fill=True))
            changed = json.dumps(m).encode()
            with self.subTest(key=key), self.assertRaisesRegex(v.Refused, f'overlaps .*{key}'):
                self.check(manifest=changed, use_pin=sha256(changed).hexdigest())
            with self.assertRaisesRegex(v.Refused, 'independent pin mismatch'):
                self.check(manifest=changed)
        missing = b'{"memory_layout":{"occupied":[]},"sections":[]}'
        with self.assertRaisesRegex(v.Refused, 'missing/empty'):
            self.check(manifest=missing, use_pin=sha256(missing).hexdigest())
        p = bound_code(self.primary, flip(self.primary[0], E-0x84000000))
        with patch.object(self, 'pin', tuple(sha256(x).hexdigest() for x in p)):
            with self.assertRaisesRegex(v.Refused, 'window is not zero fill'):
                self.check(primary=p)

    def test_elf_shape_and_bindings(self):
        body, _ = synthetic_text()
        with self.assertRaisesRegex(v.Refused, 'exactly one nonempty allocated section'):
            self.check(elf=elf32(body, extra=True))
        oversized = body + bytes(0xa00 + 2 - len(body))
        with self.assertRaisesRegex(v.Refused, 'invalid .cold_prefix extent'):
            self.check(elf=elf32(oversized))
        for name in H:
            with self.subTest(name=name), self.assertRaisesRegex(v.Refused, f'wrong absolute binding for {name}'):
                self.check(elf=binding_patch(self.elf, name))
        with self.assertRaisesRegex(v.Refused, 'ELF: independent pin mismatch'):
            self.check(elf_pin='0'*64)

    def reject_text(self, pc, new, why):
        pair, elf = text_patch(self.candidate, self.elf, pc, new)
        with self.assertRaisesRegex(v.Refused, why):
            self.check(pair, elf)

    def test_generated_transfers_and_actual_terminal(self):
        p = self.sites['rejoin']
        self.reject_text(p, jal(p, 0x8400e37a, 1), 'terminal instruction must be JAL x0')
        self.reject_text(p, jal(p, 0x8400e37e), 'terminal instruction must be JAL x0')
        self.reject_text(self.sites['s0_lo'], iword(0x13, 8, 8, 0xfd), 'unproved rejoin')
        for dst in (0x8400f832, 0x84047000):
            with self.subTest(target=hex(dst)):
                p = self.sites['first']
                self.reject_text(p, jal(p, dst, 1), f'forbidden/unbound transfer .*{dst:#x}')
                p = self.sites['second']
                self.reject_text(p, auipc_jalr(p, dst+1, 1, 1), f'forbidden/unbound transfer .*{dst:#x}')
        self.reject_text(self.sites['second'], lui(5, 0x84047000) + h(0x9282) + h(1),
                         'forbidden/unbound transfer .*0x84047000')  # c.jalr t0
        self.reject_text(self.sites['branch0'], cbnez_a0(4), 'bad instruction boundary')
        self.reject_text(self.sites['first'], w(0x00000013), 'no reachable transfer to w17_first')
        self.reject_text(self.sites['save_ra'], h(0xc62a), 'unproved return link')  # save a0, not ra

    def test_generated_stores(self):
        p = self.sites['write1']  # same LUI base as the start and gate cache words
        for off, width_funct in ((0x708, 2), (0x70c, 2), (0x710, 2), (0x714, 2), (0x718, 2),
                                 (0x724, 2), (0x728, 2), (0x72c, 0)):
            with self.subTest(off=hex(off)):
                self.reject_text(p, store(10, 5, off, width_funct), 'forbidden store')
        self.reject_text(p, store(10, 3, 0), 'unproved/forbidden store')
        self.reject_text(self.sites['save_ra'], h(0xce06), 'outside private frame')  # current sp+28 = native sp+12


class LocalArtifacts(unittest.TestCase):
    def test_exact_primary_and_in_memory_mutations(self):
        if LOCAL is None:
            self.skipTest('no local file inputs; run with --local to include the exact-primary baseline')
        p, c = v.read_pair(LOCAL.primary), v.read_pair(LOCAL.candidate)
        elf, manifest = v.blob(LOCAL.cold_elf), v.blob(LOCAL.selected_manifest)
        opts = dict(expected_manifest_sha256=LOCAL.selected_manifest_sha256)
        r = v.verify(p, c, elf, manifest, **opts, expected_elf_sha256=LOCAL.elf_sha256)
        for label, raw, why in raw_mutations(p, c, r['code_ranges'][1][1]):
            with self.subTest(label=label), self.assertRaisesRegex(v.Refused, why):
                v.verify(p, raw, elf, manifest, **opts)
        # The next two negatives test linked text/metadata, not the optional original ELF pin.
        pc = r['text']['terminal_jal']
        bad_pair, bad_elf = text_patch(c, elf, pc, jal(pc, 0x8400e37a, 1))
        with self.assertRaisesRegex(v.Refused, 'terminal instruction must be JAL x0'):
            v.verify(p, bad_pair, bad_elf, manifest, **opts)
        with self.assertRaisesRegex(v.Refused, 'wrong absolute binding for w17_rejoin'):
            v.verify(p, c, binding_patch(elf, 'w17_rejoin'), manifest, **opts)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--local']:
        LOCAL = v.arguments(argparse.ArgumentParser(description=__doc__)).parse_args(sys.argv[2:])
        unittest.main(argv=sys.argv[:1], verbosity=2)
    else:
        unittest.main()
