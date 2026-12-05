"""Link-contract tests using small instruction strings and an in-memory ELF32.

The fixture has real ELF section/string/symbol tables consumed by pyelftools.
Nothing is compiled, loaded, or written to disk by the fixture.
"""

from io import BytesIO
import struct
import unittest

import synthetic_contract as rx

SITE, START, RESUME = 0x84009da4, 0x84058800, 0x84009da8
BODY, LOCAL, END = START + 0x40, START + 0x100, START + 0x800
FORWARD, PUBLISH = 0x84057400, 0x84057200
OLD_FORWARD, OLD_PUBLISH = 0x8400f1ea, 0x8400f1b4
POP, PUT, DIAG = 0x84004c16, 0x84004b96, 0x8400bad6
SAVE = struct.pack('<HH', 0x1141, 0xc606)  # c.addi sp,-16; c.swsp ra,12(sp)
RESTORE = struct.pack('<HHH', 0x40b2, 0x0141, 0x8082)  # c.lwsp ra,12(sp); adjust sp; ret


def h(n):
    return struct.pack('<H', n)


def w(n):
    return struct.pack('<I', n)


def jal(pc, dest, rd=1):
    n = dest - pc
    if not (-(1 << 20) <= n < 1 << 20 and n % 2 == 0):
        raise ValueError('fixture JAL out of range')
    return w(((n & 0x100000) << 11) | ((n & 0x7fe) << 20) | ((n & 0x800) << 9)
             | (n & 0xff000) | (rd << 7) | 0x6f)


def branch(pc, dest, rs1, rs2, f3):
    n = dest - pc
    if not (-4096 <= n < 4096 and n % 2 == 0):
        raise ValueError('fixture branch out of range')
    return w(((n & 0x1000) << 19) | ((n & 0x7e0) << 20) | ((n & 0x1e) << 7)
             | ((n & 0x800) >> 4) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | 0x63)


def materialize(reg, value):
    upper = (value + 0x800) & 0xfffff000
    lo = (value - upper) & 0xfff
    return w(upper | (reg << 7) | 0x37) + w((lo << 20) | (reg << 15) | (reg << 7) | 0x13)


def veneer(pc, target, base, link):
    n = target - pc
    hi = (n + 0x800) & ~0xfff
    lo = n - hi
    return w((hi & 0xfffff000) | (base << 7) | 0x17) + w(((lo & 0xfff) << 20)
                                                         | (base << 15) | (link << 7) | 0x67)


def gate(*, branch_kind=7, ring_reg=10, replay=0x00251713, fallback=RESUME, fallback_rd=0,
         fallback_indirect=False):
    return (h(0x4289)  # c.li t0,2
            + branch(START + 2, START + 10, ring_reg, 5, branch_kind)
            + jal(START + 6, BODY, 0) + w(replay)
            + (veneer(START + 14, fallback, 6, fallback_rd) if fallback_indirect
               else jal(START + 14, fallback, fallback_rd)))


def threshold_gate():
    return (w(0x00253293)  # sltiu t0,a0,2
            + branch(START + 4, START + 12, 5, 0, 0)
            + jal(START + 8, BODY, 0) + w(0x00251713)
            + materialize(6, RESUME) + h(0x8302))  # c.jr t1


def service(*, pub=PUBLISH, pub_insn=0x9282, local_call=True, clobber_at_join=False,
            literal=None, return_to=None):
    text = SAVE + jal(BODY + 4, POP)
    # LOCAL - (BODY + 8) = 0xb8; its fixed RV32 C.JAL encoding.
    text += h(0x2865 if local_call else 0x0001)
    text += materialize(5, pub)
    if clobber_at_join:
        pc = BODY + len(text)
        text += branch(pc, pc + 8, 10, 0, 0) + w(0x00012283)  # lw t0,0(sp) on one arm
    text += h(pub_insn)  # c.jalr t0 by default
    if literal is not None:
        text += materialize(7, literal)  # address-valued data, no transfer through t2
    text += jal(BODY + len(text), PUT)
    text += jal(BODY + len(text), DIAG)
    if return_to is not None:
        return text + materialize(1, return_to) + h(0x8082)
    return text + RESTORE


def subroutine(target=FORWARD):
    # AUIPC/JALR with rs1 == rd == ra: use the pre-link value to compute target.
    return SAVE + veneer(LOCAL + 4, target, 1, 1) + RESTORE


def fixture(*, patch=None, dispatch=None, body=None, local=None, extra_sections=(),
            extra_symbols=(), body_size=None, machine=243, elf_type=2, entry=START):
    """Return a seekable ELF stream. Section tuples are (name,type,flags,VA,data)."""
    patch = jal(SITE, START, 0) if patch is None else patch
    dispatch = gate() if dispatch is None else dispatch
    body = service() if body is None else body
    local = subroutine() if local is None else local
    sections = [('', 0, 0, 0, b''), ('.rx.patch', 1, 6, SITE, patch),
                ('.rx.gate', 1, 6, START, dispatch), ('.rx.text', 1, 6, BODY, body),
                ('.rx.local', 1, 6, LOCAL, local), *extra_sections]
    symbols = [('w24_rx_entry', START, len(dispatch), 2, 0x12),
               ('w23_rx_service', BODY, len(body) if body_size is None else body_size, 3, 0x12),
               ('local_forward', LOCAL, len(local), 4, 0x12), *extra_symbols]
    names = bytearray(b'\0')
    symtab = bytearray(16)
    for name, value, size, ndx, info in symbols:
        off = len(names) if name else 0
        if name:
            names += name.encode('ascii') + b'\0'
        symtab += struct.pack('<IIIBBH', off, value, size, info, 0, ndx)
    symtab_index = len(sections)
    sections.extend([('.symtab', 2, 0, 0, symtab), ('.strtab', 3, 0, 0, names)])
    shnames = bytearray(b'\0')
    offsets = [0]
    for name, _, _, _, _ in sections[1:] + [('.shstrtab', 3, 0, 0, None)]:
        offsets.append(len(shnames))
        shnames += name.encode('ascii') + b'\0'
    sections.append(('.shstrtab', 3, 0, 0, shnames))

    data = bytearray(52)
    headers = [bytes(40)]
    for index, (name, typ, flags, addr, payload) in enumerate(sections[1:], 1):
        align = 4 if name == '.symtab' else 2 if flags & 4 else 1
        data += bytes(-len(data) % align)
        offset = len(data)
        data += payload
        link, info, entsize = (symtab_index + 1, 1, 16) if index == symtab_index else (0, 0, 0)
        headers.append(struct.pack('<10I', offsets[index], typ, flags, addr, offset, len(payload),
                                   link, info, align, entsize))
    data += bytes(-len(data) % 4)
    shoff = len(data)
    data += b''.join(headers)
    ident = b'\x7fELF\x01\x01\x01' + bytes(9)  # ELFCLASS32, ELFDATA2LSB, EV_CURRENT
    data[:52] = struct.pack('<16sHHIIIIIHHHHHH', ident, elf_type, machine, 1, entry, 0, shoff,
                            1, 52, 0, 0, 40, len(sections), len(sections) - 1)
    return BytesIO(data)


class ContractTests(unittest.TestCase):
    def check(self, **kwargs):
        return rx.verify_stream(fixture(**kwargs), page_end=END)

    def reject(self, expected, **kwargs):
        with self.assertRaisesRegex(rx.ContractError, expected):
            self.check(**kwargs)

    def test_good_overlay_and_actual_call_pcs(self):
        report = self.check(extra_sections=[('.rx.constants', 1, 2, END - 2, h(11))],
                            extra_symbols=[('w23_band_forward', FORWARD, 0, 0xfff1, 0x10)])
        self.assertEqual((report.redirect, report.dispatcher, report.service, report.resume),
                         (SITE, START, BODY, RESUME))
        self.assertEqual({(c.pc, c.target, c.width, c.form) for c in report.calls}, {
            (BODY + 4, POP, 4, 'jal'), (LOCAL + 8, FORWARD, 4, 'jalr'),
            (BODY + 18, PUBLISH, 2, 'c.jalr'), (BODY + 20, PUT, 4, 'jal'),
            (BODY + 24, DIAG, 4, 'jal'),
        })

    def test_gate_forms_and_jalr_low_bit(self):
        for dispatch in (gate(fallback_indirect=True), threshold_gate()):
            with self.subTest(dispatch=dispatch.hex()):
                report = self.check(dispatch=dispatch, body=service(pub=PUBLISH | 1))
                self.assertIn(PUBLISH, {c.target for c in report.calls})

    def test_redirect_must_be_one_no_link_instruction(self):
        self.reject('single four-byte JAL x0', patch=jal(SITE, START, 1))
        self.reject('single four-byte JAL x0', patch=jal(SITE, BODY, 0))
        self.reject('outside the one redirect', patch=jal(SITE, START, 0) + w(0x13))
        self.reject('outside the one redirect', extra_sections=[('.old.call', 1, 6, 0x84009eb6, w(0x13))])
        self.reject('duplicate public redirect', extra_sections=[('.other.patch', 1, 6, SITE, jal(SITE, START, 0))])

    def test_window_and_symbol_bounds(self):
        self.reject('outside the one redirect', extra_sections=[('.past', 1, 2, END - 1, b'xx')])
        self.reject('overlapping allocated sections', extra_sections=[('.overlap', 1, 2, BODY, b'xx')])
        self.reject('symbol outside section', body_size=len(service()) + 2)
        self.reject('nonempty, halfword-aligned function', body_size=0)
        self.reject('overlapping function extents', extra_symbols=[('overlap', BODY + 2, 4, 3, 0x12)])
        self.reject('duplicate or misplaced', extra_symbols=[('w23_rx_service', BODY, len(service()), 3, 0x12)])

    def test_final_rv32_elf_and_resolution(self):
        self.reject('expected a little-endian RV32 ELF', machine=62)
        self.reject('linked ET_EXEC', elf_type=1)
        self.reject('unexpected ELF entry', entry=BODY)
        for sym in [('undefined_helper', 0, 0, 0, 0x10), ('weak_hook', 0, 0, 0, 0x20),
                    ('', 0, 0, 0, 0), ('tentative', 4, 4, 0xfff2, 0x11)]:
            with self.subTest(symbol=sym):
                self.reject('unresolved symbol', extra_symbols=[sym])
        self.reject('expected a unique absolute binding',
                    extra_symbols=[('w23_band_publish', OLD_PUBLISH, 0, 0xfff1, 0x10)])

    def test_dispatch_retains_two_argument_abi_and_unsigned_domain(self):
        self.reject('only ring 0/1', dispatch=gate(branch_kind=5))  # signed bge admits high-bit a0
        self.reject('original ring argument', dispatch=gate(ring_reg=11))  # budget-dependent
        self.reject('preserve ABI registers', dispatch=h(0x4589) + gate()[2:])  # li a1,2
        self.reject('only ring 0/1', dispatch=h(0x428d) + gate()[2:])  # li t0,3

    def test_fallback_replays_exactly_the_displaced_word_and_preserves_ra(self):
        self.reject('displaced prologue replayed', dispatch=gate(replay=0x00000013))
        self.reject('exact displaced prologue', dispatch=gate(replay=0x00351713))  # slli a4,a0,3
        self.reject('no-link', dispatch=gate(fallback_rd=1, fallback_indirect=True))
        self.reject('unexpected dispatcher destination', dispatch=gate(fallback=RESUME + 4))

    def test_targets_not_literals_or_unreached_functions(self):
        self.check(body=service(literal=OLD_FORWARD))
        self.reject('missing reachable linked helper.*w23_band_forward', body=service(local_call=False))
        self.reject('legacy helper 0x8400f1ea', local=subroutine(OLD_FORWARD))
        self.reject('legacy helper 0x8400f1b4', body=service(pub=OLD_PUBLISH | 1))
        self.reject('unexpected C call target 0x84057402', local=subroutine(FORWARD + 2))
        self.reject('unexpected no-link C jump', body=service(pub_insn=0x8282))  # c.jr t0

    def test_bad_indirect_transfers_and_mid_instruction_target(self):
        self.reject('unresolved indirect control transfer', body=service(clobber_at_join=True))
        self.reject('legacy helper 0x8400f1b4', body=service(return_to=OLD_PUBLISH))
        self.reject('not an instruction in function', body=branch(BODY, BODY + 2, 0, 0, 0) + service()[4:])


if __name__ == '__main__':
    unittest.main()
