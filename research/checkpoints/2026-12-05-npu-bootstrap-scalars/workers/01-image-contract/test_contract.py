"""Inert synthetic layout controls and the required no-skip actual file test.

Run `python -m unittest test_contract` with the five W30_* paths set. To run
only numerical/unit controls: `python -m unittest test_contract.UnitControls`.
No actual file is changed, and the synthetic byte arrays are never executed.
"""

import json
import struct
import unittest

import contract

BASE = 0x84000000
BEGIN, END = 0x8405C800, 0x8405D000
# Literal independent test expectations, including the adjacent second/third sites.
EDGES = (
    ("band", ".sc_band0", 0x8400DCC2, 0x8400DCC6),
    ("store", ".sc_force", 0x8400DAD4, 0x8400DAD8),
    ("first", ".sc_force", 0x8400DAE0, 0x8400DAE4),
    ("second", ".sc_force", 0x8400DB0A, 0x8400DB0E),
    ("third", ".sc_force", 0x8400DB0E, 0x8400DB12),
)
CNOP = b"\x01\x00"
NOP32 = b"\x13\0\0\0"


def _word(n):
    return struct.pack("<I", n)


def _jal(pc, dest, link=0):
    imm = (dest - pc) % (1 << 21)
    return _word(0x6f | link << 7 | (imm // (1 << 20)) << 31
                 | ((imm // (1 << 12)) % 256) << 12 | ((imm // 2048) % 2) << 20
                 | ((imm // 2) % 1024) << 21)


def _long_tail(pc, dest, link=0):
    # AUIPC with a signed displacement and a JALR based on the same register.
    high, low = divmod(dest - pc + 2048, 4096)
    return _word((high % (1 << 20)) << 12 | 5 << 7 | 0x17) + _word(
        ((low - 2048) % 4096) << 20 | 5 << 15 | link << 7 | 0x67)


def _elf(sections, symbols=None):
    """Build minimal fixture metadata; this is not a project firmware build."""
    body = bytearray(52 + 32 * len(sections))
    names = bytearray(b"\0")
    headers = [(0,) * 10]
    indices = {}

    def add(name, kind, flags, pc, blob, *, align=1, link=0, info=0, entsize=0):
        body.extend(bytes(-len(body) % align))
        name_off, off = len(names), len(body)
        indices[name] = len(headers)
        names.extend(name.encode("ascii") + b"\0")
        headers.append((name_off, kind, flags, pc, off, len(blob), link, info, align, entsize))
        body.extend(blob)
        return off

    for i, (name, (pc, data)) in enumerate(sections.items()):
        off = add(name, 1, 6, pc, data, align=2)
        struct.pack_into("<8I", body, 52 + 32 * i, 1, off, pc, pc, len(data), len(data), 5, 2)
    if symbols:
        strings = bytearray(b"\0")
        entries = bytearray(16)
        for name, (section, pc, size) in symbols.items():
            entries += struct.pack("<IIIBBH", len(strings), pc, size, 0x12, 0, indices[section])
            strings.extend(name.encode("ascii") + b"\0")
        add(".strtab", 3, 0, 0, strings)
        add(".symtab", 2, 0, 0, entries, align=4, link=indices[".strtab"], info=1, entsize=16)
    name_off, str_index = len(names), len(headers)
    names.extend(b".shstrtab\0")
    headers.append((name_off, 3, 0, 0, len(body), len(names), 0, 0, 1, 0))
    body.extend(names)
    body.extend(bytes(-len(body) % 4))
    shoff = len(body)
    for row in headers:
        body += struct.pack("<10I", *row)
    struct.pack_into("<16sHHIIIIIHHHHHH", body, 0, b"\x7fELF\x01\x01\x01", 2, 243, 1,
                     0, 52, shoff, 1, 52, 32, len(sections), 40, len(headers), str_index)
    return bytes(body)


def _flip(blob, pc):
    i = pc - BASE
    return blob[:i] + bytes([blob[i] ^ 1]) + blob[i + 1:]


class Fixture:
    def __init__(self):
        self.sections = {".sc_force": (0x8400DACE, CNOP * 50), ".sc_band0": (0x8400DCC0, CNOP * 13)}
        for _, section, site, _ in EDGES:
            self.put(section, site, NOP32)
        self.stock = {section + ".reference": item for section, item in self.sections.items()}
        shipping = bytearray(END - BASE + 32)
        for pc, data in self.stock.values():
            shipping[pc - BASE:pc - BASE + len(data)] = data
        self.shipping = bytes(shipping)
        shipping[0x12], shipping[-1] = 0xA5, 0x55  # two unrelated older W29 changes
        self.w29 = bytes(shipping)
        self.symbols = {"w30_force": (".sc_force", 0x8400DACE, 100),
                        "w30_band0": (".sc_band0", 0x8400DCC0, 26)}
        self.sections[".sc_routes"] = (BEGIN + 0x20, bytes(74))
        self.sections[".sc_text"] = (BEGIN + 0xF0, CNOP * 3)
        for i, helper in enumerate(("w30_band_line", "w30_flag_store", "w30_flag_read")):
            self.symbols[helper] = (".sc_text", BEGIN + 0xF0 + 2 * i, 2)
        for i, (role, section, site, resume) in enumerate(EDGES):
            route = BEGIN + 0x20 + 16 * i
            self.symbols[f"w30_{role}_route"] = (".sc_routes", route, 10 if role == "third" else 6)
            self.put(section, site, _jal(site, route))
            self.tail(role, resume)

    def put(self, section, pc, replacement):
        start, data = self.sections[section]
        i = pc - start
        self.sections[section] = (start, data[:i] + replacement + data[i + len(replacement):])

    def tail(self, role, dest, link=0):
        section, route, _ = self.symbols[f"w30_{role}_route"]
        jump = _long_tail if role == "third" else _jal
        self.put(section, route, CNOP + jump(route + 2, dest, link))

    def flat(self):
        child = bytearray(self.w29)
        for pc, data in self.sections.values():
            child[pc - BASE:pc - BASE + len(data)] = data
        return bytes(child)

    def verify(self, **override):
        inputs = dict(elf_blob=_elf(self.sections, self.symbols), stock_blob=_elf(self.stock),
                      w29=self.w29, child=self.flat(), shipping=self.shipping)
        inputs.update(override)
        return contract._verify(**inputs)


class UnitControls(unittest.TestCase):
    def test_exact_positive_layout_and_measured_differences(self):
        f = Fixture()
        result = f.verify()
        for role, _, site, resume in EDGES:
            self.assertEqual(result["redirects"][role],
                             {"site_pc": site, "route_pc": f.symbols[f"w30_{role}_route"][1], "resume_pc": resume})
        delta = sum(a != b for a, b in zip(f.w29, f.flat()))
        self.assertEqual(result["different_bytes"], {"w29_to_candidate": delta, "shipping_to_w29": 2,
                                                     "shipping_to_candidate": delta + 2})
        self.assertEqual(result["reservation_hole_bytes"], 2048 - 74 - 6)

    def test_all_five_redirects_require_the_right_target_and_no_link(self):
        for role, section, site, _ in EDGES:
            f = Fixture()
            target = f.symbols[f"w30_{role}_route"][1]
            for dest, rd in ((target + 2, 0), (target, 1)):
                with self.subTest(role=role, dest=dest, rd=rd):
                    f.put(section, site, _jal(site, dest, rd))
                    with self.assertRaisesRegex(contract.ContractError, f"{role}: redirect.*JAL x0"):
                        f.verify()  # the ELF and flat candidate agree with each other

    def test_all_five_routes_require_the_exact_native_return_and_no_link(self):
        for role, _, _, resume in EDGES:
            f = Fixture()
            for dest, rd in ((resume + 4, 0), (resume, 1)):
                with self.subTest(role=role, dest=dest, rd=rd):
                    f.tail(role, dest, rd)
                    with self.assertRaisesRegex(contract.ContractError, f"{role}: route tail"):
                        f.verify()

    def test_original_word_must_be_one_instruction_not_two_halfwords(self):
        f = Fixture()
        name, site = ".sc_band0.reference", 0x8400DCC2
        start, data = f.stock[name]
        f.stock[name] = (start, data[:2] + CNOP * 2 + data[6:])
        i = site - BASE
        for attr in ("w29", "shipping"):
            blob = getattr(f, attr)
            setattr(f, attr, blob[:i] + CNOP * 2 + blob[i + 4:])
        with self.assertRaisesRegex(contract.ContractError, "band: redirect is not one original four-byte instruction"):
            f.verify()

    def test_source_spans_include_unedited_tail_in_both_comparators(self):
        for name in (".sc_force.reference", ".sc_band0.reference"):
            f = Fixture()
            start, data = f.stock[name]
            for key, role in (("w29", "W29"), ("shipping", "shipping")):
                with self.subTest(span=name, comparator=key):
                    with self.assertRaisesRegex(contract.ContractError, role + " original span"):
                        f.verify(**{key: _flip(getattr(f, key), start + len(data) - 1)})
            f.stock[name] = (start, data[:-2])
            with self.assertRaisesRegex(contract.ContractError, "missing or ambiguous original span"):
                f.verify()

    def test_equal_elf_and_flat_cannot_change_an_original_tail(self):
        for section in (".sc_force", ".sc_band0"):
            f = Fixture()
            pc, data = f.sections[section]
            f.put(section, pc + len(data) - 2, b"\x05\x05")
            with self.subTest(section=section), self.assertRaisesRegex(contract.ContractError, "outside linked writes"):
                f.verify()

    def test_any_untouched_byte_must_match_w29(self):
        f = Fixture()
        child = f.flat()
        for pc in (BASE, BASE + 0x12, BEGIN, BEGIN + 0xA0, END - 1, END, BASE + len(child) - 1):
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(contract.ContractError, "outside linked writes"):
                f.verify(child=_flip(child, pc))
        with self.assertRaisesRegex(contract.ContractError, "equal RV32 extent"):
            f.verify(child=child[:-1])

    def test_reservation_bounds_and_original_zeros(self):
        f = Fixture()
        for key, role in (("w29", "W29"), ("shipping", "shipping")):
            with self.subTest(comparator=key), self.assertRaisesRegex(contract.ContractError, role + " reservation"):
                f.verify(**{key: _flip(getattr(f, key), END - 1)})
        # Coherently move the linked helper section, its symbols, and flat bytes.
        pc, data = f.sections[".sc_text"]
        f.sections[".sc_text"] = (END - 2, data)
        for n, (section, addr, size) in list(f.symbols.items()):
            if section == ".sc_text":
                f.symbols[n] = (section, END - 2 + addr - pc, size)
        with self.assertRaisesRegex(contract.ContractError, "outside fixed reservation"):
            f.verify()

    def test_independent_shipping_comparator_cannot_be_the_ancestor(self):
        f = Fixture()
        with self.assertRaisesRegex(contract.ContractError, "shipping comparator is identical to W29"):
            f.verify(shipping=f.w29)

    def test_elf_identity_mapping_symbols_and_payload_are_checked(self):
        f = Fixture()
        with self.assertRaisesRegex(contract.ContractError, "ELF/flat binding"):
            f.verify(child=_flip(f.flat(), BEGIN + 0xF0))
        elf = bytearray(_elf(f.sections, f.symbols))
        elf[5] = 2  # EI_DATA, not little-endian
        with self.assertRaisesRegex(contract.ContractError, "expected linked little-endian ELF32"):
            f.verify(elf_blob=bytes(elf))
        elf[5] = 1
        struct.pack_into("<I", elf, 52 + 24, 4)  # first PT_LOAD loses execute permission
        with self.assertRaisesRegex(contract.ContractError, "inconsistent PT_LOAD mapping"):
            f.verify(elf_blob=bytes(elf))
        f.symbols["w30_force"] = (".sc_force", 0x8400DACE, 98)
        with self.assertRaisesRegex(contract.ContractError, "wrong stationary symbol extent"):
            f.verify()


class ActualFileTest(unittest.TestCase):
    def test_actual_w30_files(self):
        # Intentionally fails for missing paths; synthetic success is no substitute.
        result = json.loads(json.dumps(contract.check()))
        self.assertEqual(result["code_sha256"]["w29"],
                         "b1db7bdaff2a5ebbee1f2fde60571fc1030878cd58df1eb3d50c1025be177713")
        self.assertEqual(set(result["redirects"]), {role for role, _, _, _ in EDGES})
        for role, _, site, resume in EDGES:
            self.assertEqual(result["redirects"][role]["site_pc"], site)
            self.assertEqual(result["redirects"][role]["resume_pc"], resume)
        counts = result["different_bytes"]
        self.assertGreater(counts["w29_to_candidate"], 0)
        self.assertEqual(counts["shipping_to_candidate"], counts["shipping_to_w29"] + counts["w29_to_candidate"])


if __name__ == "__main__":
    unittest.main()
