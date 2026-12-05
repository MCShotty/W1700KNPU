"""Isolated synthetic section-overlay controls. No firmware or toolchain needed."""
from dataclasses import dataclass
import hashlib
import struct
from typing import NamedTuple
import unittest
from unittest.mock import patch

import contract


BASE = 0x84000000
ISLAND, LIMIT = 0x8405C000, 0x8405C800
DIAG, MOVE = 0x8400FBA0, 0x8400FBA4


class Wrapper(NamedTuple):
    request: int
    name: str
    pc: int
    size: int
    call: int
    impl: int
    link: int
    reader: str


# Independent fixture metadata; deliberately not derived from contract._WRAPPERS.
WRAPPERS = (
    Wrapper(18, "band0",   0x8400FF88, 20, 0x8400FF90, 0x8400DCC0, 0x8400FF94, "byte"),
    Wrapper(32, "txcheck", 0x8400FB84, 48, 0x8400FBA6, 0x8400E30E, 0x8400FBAA, "word"),
    Wrapper(8,  "pkt",     0x8400FEBE, 18, 0x8400FEC4, 0x8400DBBE, 0x8400FEC8, "word"),
    Wrapper(23, "txpkt",   0x8400FB2E, 18, 0x8400FB34, 0x8400E2BC, 0x8400FB38, "word"),
    Wrapper(7,  "ba",      0x8400FEAC, 18, 0x8400FEB2, 0x8400DC0E, 0x8400FEB6, "word"),
    Wrapper(12, "force",   0x8400FF0C, 20, 0x8400FF14, 0x8400DACE, 0x8400FF18, "byte"),
)
BAND, TX, PKT, TXPKT, BA, FORCE = WRAPPERS
PLAIN = (BAND, PKT, TXPKT, BA, FORCE)


def half(n):
    return struct.pack("<H", n)


def word(n):
    return struct.pack("<I", n)


def i_type(op, rd, f3, rs1, imm):
    return word(op | rd << 7 | f3 << 12 | rs1 << 15 | (imm & 0xFFF) << 20)


def jal(pc, target, rd):
    d = target - pc
    assert d % 2 == 0 and -(1 << 20) <= d < (1 << 20)
    return word(0x6F | rd << 7 | (d & 0x100000) << 11 | (d & 0x7FE) << 20 |
                (d & 0x800) << 9 | (d & 0xFF000))


def cjal(pc, target):
    d = target - pc
    assert d % 2 == 0 and -2048 <= d < 2048
    return half(0x2001 | (d & 0x800) << 1 | (d & 0x10) << 7 | (d & 0x300) << 1 |
                (d & 0x400) >> 2 | (d & 0x40) << 1 | (d & 0x80) >> 1 |
                (d & 0xE) << 2 | (d & 0x20) >> 3)


NOP, RET = half(0x0001), half(0x8082)


@dataclass
class Part:
    name: str
    data: bytearray
    flags: int = 6
    kind: int = 1


@dataclass
class Symbol:
    pc: int
    size: int
    section_pc: int


class Fixture:
    def __init__(self):
        self.parent = bytearray(LIMIT - BASE + 32)
        self.parent[-1] = 0xA5  # tail is also compared, not just the mapped prefix
        self.parts = {}
        self.symbols = {}
        self.routes = {}
        self.calls = {}
        self.restores = {}
        self.adjusts = {}
        self.tails = {}
        self.readers = {"byte": ISLAND + 0x700, "word": ISLAND + 0x70C}

        routes = bytearray(0x180)
        for index, w in enumerate(WRAPPERS):
            tx = w == TX
            old = bytearray(NOP * (w.size // 2))
            if tx:
                old[DIAG - w.pc:MOVE - w.pc] = jal(DIAG, 0x8400DC50, 1)
                old[MOVE - w.pc:MOVE - w.pc + 2] = half(0x4408)  # c.lw a0,8(s0)
            elif w.reader == "byte":
                old[:4] = i_type(0x03, 10, 4, 10, 8)
            else:
                old[:4] = half(0x4508) + half(0x717D)  # c.lw a0,8(a0); sp -= 16
            old[w.call - w.pc:w.link - w.pc] = jal(w.call, w.impl, 1)
            old[-2:] = RET
            self.put_parent(w.pc, old)
            self.put_parent(w.impl, RET)

            route_pc = ISLAND + index * 0x40
            self.routes[w] = route_pc
            new = old.copy()
            if tx:
                new[MOVE - w.pc:MOVE - w.pc + 2] = half(0x8522)  # c.mv a0,s0
                new[w.call - w.pc:w.link - w.pc] = jal(w.call, route_pc, 1)
            else:
                new[:4] = jal(w.pc, route_pc, 0)
            self.parts[w.pc] = Part(f".fixture_{index}", new)

            # For the displaced native stack decrement, keep a delta of -16.
            frame = 0x713D if w.reader == "word" and not tx else 0x717D
            body = half(frame) + half(0xC606) + NOP  # c.swsp ra,12(sp); nop
            call_pc = self.calls[w] = route_pc + len(body)
            target = self.readers[w.reader]
            if w == BAND:
                body += cjal(call_pc, target)  # the reader's link is call_pc+2
            elif w == FORCE:
                # An unrelaxed call with rd == rs1 in JALR.
                delta = target - call_pc
                upper = (delta + 0x800) & ~0xFFF
                body += word(0x97 | (upper & 0xFFFFF000))  # auipc ra,upper
                body += i_type(0x67, 1, 0, 1, delta - upper)
            else:
                body += jal(call_pc, target, 1)
            self.restores[w] = route_pc + len(body)
            body += half(0x40B2)  # c.lwsp ra,12(sp)
            self.adjusts[w] = route_pc + len(body)
            body += i_type(0x13, 2, 0, 2, 16)
            tail_pc = self.tails[w] = route_pc + len(body)
            body += jal(tail_pc, w.impl if tx else w.pc + 4, 0)
            start = route_pc - ISLAND
            routes[start:start + len(body)] = body
            self.symbols[f"w29_{w.name}_route"] = Symbol(route_pc, len(body), ISLAND)

        byte_pc = self.readers["byte"]
        byte = i_type(0x03, 10, 4, 10, 8) + i_type(0x67, 0, 0, 1, 0)
        word_reader = half(0x4508) + RET
        self.parts[ISLAND] = Part(".fixture_routes", routes)
        self.parts[byte_pc] = Part(".fixture_text", bytearray(byte + NOP * 2 + word_reader))
        self.symbols["w29_read_byte"] = Symbol(byte_pc, len(byte), byte_pc)
        self.symbols["w29_read_word"] = Symbol(self.readers["word"], len(word_reader), byte_pc)

    def put_parent(self, pc, data):
        start = pc - BASE
        self.parent[start:start + len(data)] = data

    def put(self, pc, data):
        for start, part in self.parts.items():
            if start <= pc and pc + len(data) <= start + len(part.data):
                part.data[pc - start:pc - start + len(data)] = data
                return
        raise AssertionError(f"no fixture section for 0x{pc:08x}")

    def child(self):
        raw = self.parent.copy()
        for pc, part in self.parts.items():
            off = pc - BASE
            raw[off:off + len(part.data)] = part.data
        return raw

    def elf(self):
        blob = bytearray(52)
        sh = [(0,) * 10]
        shnames = bytearray(b"\0")

        def align(n):
            blob.extend(bytes((-len(blob)) % n))

        def add(name, data, pc=0, kind=1, flags=0, link=0, info=0, alignment=1, entsize=0):
            no = len(shnames)
            shnames.extend(name.encode("ascii") + b"\0")
            align(alignment)
            index = len(sh)
            sh.append((no, kind, flags, pc, len(blob), len(data), link, info, alignment, entsize))
            if kind != 8:
                blob.extend(data)
            return index

        indices = {pc: add(p.name, p.data, pc, p.kind, p.flags, alignment=2)
                   for pc, p in self.parts.items()}
        names, symtab = bytearray(b"\0"), bytearray(16)
        for name, sym in self.symbols.items():
            symtab.extend(struct.pack("<IIIBBH", len(names), sym.pc, sym.size, 0x12, 0,
                                      indices[sym.section_pc]))
            names.extend(name.encode("ascii") + b"\0")
        stroff = add(".strtab", names, kind=3)
        add(".symtab", symtab, kind=2, link=stroff, info=1, alignment=4, entsize=16)
        shstr = add(".shstrtab", shnames, kind=3)
        align(4)
        shoff = len(blob)
        for row in sh:
            blob.extend(struct.pack("<10I", *row))
        struct.pack_into("<16sHHIIIIIHHHHHH", blob, 0, b"\x7fELF\x01\x01\x01",
                         2, 243, 1, 0, 0, shoff, 1, 52, 0, 0, 40, len(sh), shstr)
        return blob


class ContractTests(unittest.TestCase):
    def checked(self, f, *, elf=None, child=None):
        # Only the fixture identity is substituted, inside this test helper.
        # Coherent negatives still go through the *public* validate() checks.
        with patch.object(contract, "_PARENT_SHA256", hashlib.sha256(f.parent).hexdigest()):
            return contract.validate(f.elf() if elf is None else elf, f.parent,
                                     f.child() if child is None else child)

    def test_accepts_complete_overlay_and_reports_true_links(self):
        f = Fixture()
        child = f.child()
        result = self.checked(f, child=memoryview(child))
        self.assertEqual(result.public_bytes, 142)
        self.assertEqual(result.code_size, len(child))
        self.assertEqual(result.changed_code_bytes, sum(a != b for a, b in zip(f.parent, child)))
        self.assertEqual(result.public_changed_bytes + result.island_changed_bytes,
                         result.changed_code_bytes)
        public_delta = sum(f.parent[pc - BASE] != child[pc - BASE]
                           for w in WRAPPERS for pc in range(w.pc, w.pc + w.size))
        self.assertEqual(result.public_changed_bytes, public_delta)
        self.assertEqual(result.child_sha256, hashlib.sha256(child).hexdigest())
        self.assertEqual(tuple(s.pc for s in result.island_sections), (ISLAND, ISLAND + 0x700))
        self.assertEqual([r.request for r in result.wrappers], [18, 32, 8, 23, 7, 12])
        for r, w in zip(result.wrappers, WRAPPERS):
            with self.subTest(wrapper=w.name):
                self.assertEqual((r.public.pc, r.public.size), (w.pc, w.size))
                self.assertEqual((r.native_call_pc, r.native_impl_pc, r.native_return_pc),
                                 (w.call, w.impl, w.link))
                self.assertEqual((r.route_pc, r.reader_pc), (f.routes[w], f.readers[w.reader]))
                self.assertEqual(r.dispatch_pc, w.call if w == TX else w.pc)
                self.assertEqual(r.island_exit_pc, w.impl if w == TX else w.pc + 4)
                self.assertEqual(r.diagnostic_return_pc, MOVE if w == TX else None)
                self.assertEqual(r.stack_delta, -16 if w.reader == "word" and w != TX else 0)

    def test_direct_parent_size_and_whole_reservation(self):
        f = Fixture()
        self.assertEqual(contract._PARENT_SHA256,
                         "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c")
        with self.assertRaisesRegex(contract.ContractError, "pinned direct W28"):
            contract.validate(f.elf(), f.parent, f.child())
        with self.assertRaisesRegex(contract.ContractError, "CODE size mismatch"):
            self.checked(f, child=f.child()[:-1])
        f.put_parent(ISLAND + 0x500, b"\x01")  # not covered by any ELF section
        with self.assertRaisesRegex(contract.ContractError, "reservation is not zero"):
            self.checked(f)

    def test_all_six_sections_must_be_complete_and_match_elf_end_to_end(self):
        for w in WRAPPERS:
            with self.subTest(wrapper=w.name):
                f = Fixture()
                child = f.child()
                child[w.pc + w.size - 1 - BASE] ^= 1
                with self.assertRaisesRegex(contract.ContractError, "ELF/raw mismatch"):
                    self.checked(f, child=child)
                del f.parts[w.pc].data[-2:]
                with self.assertRaisesRegex(contract.ContractError, "incomplete or oversized public"):
                    self.checked(f)
                del f.parts[w.pc]
                with self.assertRaisesRegex(contract.ContractError, "missing complete public"):
                    self.checked(f)

    def test_coherent_changes_to_native_calls_are_refused(self):
        for w in WRAPPERS:
            with self.subTest(wrapper=w.name):
                f = Fixture()
                if w == TX:
                    f.put(DIAG, jal(DIAG, 0x8400DC52, 1))
                else:
                    f.put(w.call, jal(w.call, w.impl + 2, 1))
                with self.assertRaisesRegex(contract.ContractError, "changed native bytes"):
                    self.checked(f)
        # Not just an equality test: even the isolated fixture parent must have
        # the correct JAL at the original native call PC.
        f = Fixture()
        bad = jal(BAND.call, BAND.impl + 2, 1)
        f.put_parent(BAND.call, bad)
        f.put(BAND.call, bad)
        with self.assertRaisesRegex(contract.ContractError, "original native call"):
            self.checked(f)

    def test_five_exact_plain_dispatches(self):
        for w in PLAIN:
            for link, offset in ((1, 0), (0, 2)):
                with self.subTest(wrapper=w.name, rd=link, offset=offset):
                    f = Fixture()
                    f.put(w.pc, jal(w.pc, f.routes[w] + offset, link))
                    with self.assertRaisesRegex(contract.ContractError, f"{w.name} dispatch"):
                        self.checked(f)

    def test_txcheck_is_not_a_plain_jump_or_the_old_native_call(self):
        for mode in ("old", "no-link", "wrong-move", "wide-move"):
            with self.subTest(mode=mode):
                f = Fixture()
                if mode == "old":
                    f.put(TX.call, jal(TX.call, TX.impl, 1))
                elif mode == "no-link":
                    f.put(TX.call, jal(TX.call, f.routes[TX], 0))
                elif mode == "wrong-move":
                    f.put(MOVE, half(0x8526))  # c.mv a0,s1
                else:
                    f.put(MOVE, i_type(0x13, 10, 0, 8, 0))  # consumes the next parcel
                with self.assertRaisesRegex(contract.ContractError, "TXcheck dispatch|c.mv"):
                    self.checked(f)

    def test_lookalike_jal_and_join_inside_instructions_are_refused(self):
        f = Fixture()
        # The old JAL bytes still exist at fba6, but they no longer start an instruction.
        f.put_parent(MOVE, half(0x0013))
        with self.assertRaisesRegex(contract.ContractError, "not an instruction boundary"):
            self.checked(f)
        f = Fixture()
        f.put_parent(PKT.pc + 2, half(0x0113))  # 32-bit instruction now straddles entry+4
        with self.assertRaisesRegex(contract.ContractError, "not an instruction boundary"):
            self.checked(f)

    def test_routes_preserve_real_link_sp_and_other_registers(self):
        for w in (BAND, TX):
            with self.subTest(lost_link=w.name):
                f = Fixture()
                f.put(f.restores[w], NOP)
                with self.assertRaisesRegex(contract.ContractError, r"rejoin register mismatch: x1\b"):
                    self.checked(f)
        f = Fixture()
        f.put(f.adjusts[PKT], i_type(0x13, 2, 0, 2, 20))
        with self.assertRaisesRegex(contract.ContractError, r"rejoin register mismatch: x2\b"):
            self.checked(f)
        f = Fixture()
        f.put(f.routes[BAND] + 4, half(0x0285))  # c.addi t0,1
        with self.assertRaisesRegex(contract.ContractError, r"rejoin register mismatch: x5\b"):
            self.checked(f)

    def test_reader_target_and_fixed_tail_are_independent_checks(self):
        f = Fixture()
        pc = f.calls[TX]
        f.put(pc, jal(pc, f.readers["byte"], 1))
        with self.assertRaisesRegex(contract.ContractError, "designated reader"):
            self.checked(f)
        for w, target, rd in ((PKT, PKT.link, 0), (TX, TX.impl + 2, 0), (TX, TX.impl, 1)):
            with self.subTest(wrapper=w.name, target=target, rd=rd):
                f = Fixture()
                pc = f.tails[w]
                f.put(pc, jal(pc, target, rd))
                with self.assertRaisesRegex(contract.ContractError, "terminal no-link|designated reader"):
                    self.checked(f)

    def test_reader_reads_only_fixed_snapshot_and_routes_do_not_branch(self):
        f = Fixture()
        f.put(f.readers["byte"], i_type(0x03, 10, 4, 10, 9))
        with self.assertRaisesRegex(contract.ContractError, "wrong reader load"):
            self.checked(f)
        f = Fixture()
        f.put(f.routes[BAND] + 4, half(0x0505))  # c.addi a0,1
        with self.assertRaisesRegex(contract.ContractError, "wrong reader snapshot argument"):
            self.checked(f)
        f = Fixture()
        f.put(f.readers["word"] + 2, half(0xC606))  # not a read-only leaf anymore
        with self.assertRaisesRegex(contract.ContractError, "unexpected sw"):
            self.checked(f)
        f = Fixture()
        f.put(f.routes[BAND] + 4, half(0xC011))  # conditional branch, never guessed/taken
        with self.assertRaisesRegex(contract.ContractError, "unsupported proof instruction"):
            self.checked(f)

    def test_code_gaps_include_the_reservation_gap_and_raw_tail(self):
        f = Fixture()
        for pc in (BASE + 0x100, 0x8400FB40, 0x8400FF9C, ISLAND + 0x500, LIMIT + 5):
            with self.subTest(pc=hex(pc)):
                child = f.child()
                child[pc - BASE] ^= 1
                with self.assertRaisesRegex(contract.ContractError, f"changed CODE gap at 0x{pc:08x}"):
                    self.checked(f, child=child)

    def test_island_sections_symbols_and_alignment_have_real_bounds(self):
        f = Fixture()
        f.parts[LIMIT - 2] = Part(".past", bytearray(NOP * 2))
        with self.assertRaisesRegex(contract.ContractError, "allocation outside"):
            self.checked(f)
        f = Fixture()
        f.parts[ISLAND + 0x20] = Part(".overlap", bytearray(NOP))
        with self.assertRaisesRegex(contract.ContractError, "allocated sections: overlap"):
            self.checked(f)
        f = Fixture()
        sym = f.symbols["w29_read_byte"]
        sym.pc += 2  # second parcel of a 32-bit LBU
        sym.size -= 2
        with self.assertRaisesRegex(contract.ContractError, "not an instruction boundary"):
            self.checked(f)
        f = Fixture()
        f.symbols["w29_read_word"].pc = LIMIT
        with self.assertRaisesRegex(contract.ContractError, "function outside its island section"):
            self.checked(f)
        f = Fixture()
        f.symbols["w29_read_word"].pc = f.readers["byte"]
        with self.assertRaisesRegex(contract.ContractError, "island functions: overlap"):
            self.checked(f)
        f = Fixture()
        f.put(ISLAND + 0x20, half(0x0285))
        with self.assertRaisesRegex(contract.ContractError, "non-padding bytes"):
            self.checked(f)

    def test_elf_identity_file_extents_and_file_backed_code(self):
        f = Fixture()
        for offset in (4, 5, 18):  # ELF class, byte order, machine
            with self.subTest(offset=offset):
                elf = f.elf()
                elf[offset] ^= 1
                with self.assertRaisesRegex(contract.ContractError, "linked little-endian RV32"):
                    self.checked(f, elf=elf)
        with self.assertRaisesRegex(contract.ContractError, "section header table: out of bounds"):
            self.checked(f, elf=f.elf()[:-1])
        f.parts[BA.pc].kind = 8  # SHT_NOBITS is not a complete file-backed body
        with self.assertRaisesRegex(contract.ContractError, "file-backed executable"):
            self.checked(f)


if __name__ == "__main__":
    unittest.main()
