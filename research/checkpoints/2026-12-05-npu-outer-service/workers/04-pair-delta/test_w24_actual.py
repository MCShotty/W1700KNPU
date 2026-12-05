"""Offline tests; no repository inputs are used unless all W24_* paths are set."""

from dataclasses import replace
from hashlib import sha256
from importlib.util import find_spec
import json
import os
from pathlib import Path
from struct import pack
import unittest

import w24_actual as w


CALLERS = (0x8400ED8E, 0x8400EDD8)
BAND = {0x84009E74: 0x84004C16, 0x84009EB6: 0x84057400,
        0x84009F58: 0x84057200, 0x84009F9E: 0x84057200}
EXTERNAL = {"native_pop_id": 0x84004C16, "native_put_id": 0x84004B96, "native_empty_diag": 0x8400BAD6,
            "w23_band_forward": 0x84057400, "w23_band_publish": 0x84057200, "w24_native_after_first": 0x84009DA8}


def jal(pc, target, rd=0):
    d = (target - pc) & 0x1fffff
    return pack("<I", ((d & 0x100000) << 11) | ((d & 0x7fe) << 20) | ((d & 0x800) << 9) |
                (d & 0xff000) | (rd << 7) | 0x6f)


def long_jump(pc, target, rd=1, tmp=1):
    d = target - pc
    hi = (d + 2048) // 4096
    lo = d - hi * 4096
    return pack("<II", (hi & 0xfffff) * 4096 + 128 * tmp + 0x17,
                (lo & 0xfff) * (1 << 20) + (tmp << 15) + (rd << 7) + 0x67)


def edit(blob, off, patch):
    return blob[:off] + patch + blob[off + len(patch):]


def flip(blob, off):
    return edit(blob, off, bytes([blob[off] ^ 1]))


def raw_data(code):
    # Opaque synthetic DATA prefix, including the portion of the descriptor before its CODE SHA.
    return b"\xa5" * 25664 + sha256(code).digest() + b"retained trailer\0"


def fixture():
    prologue = b"\x13\x17\x25\x00"
    parent = b"\x01\x00" * ((w.LIMIT - w.BASE + 64) // 2)
    parent = edit(parent, w.DISPATCH - w.BASE, bytes(w.LIMIT - w.DISPATCH))
    parent = edit(parent, w.PUBLIC - w.BASE, prologue)
    for pc, target in ({pc: w.PUBLIC for pc in CALLERS} | BAND).items():
        parent = edit(parent, pc - w.BASE, jal(pc, target, 1))
    dispatch = (pack("<II", 0x00253713, 0x00070463) + jal(w.DISPATCH + 8, w.BODY) +
                prologue + jal(w.DISPATCH + 16, w.PUBLIC + 4))
    text = b"\x09\xa0" + b"\x01\x00" * 244  # C.J +2 followed by C.NOPs; 490 bytes total
    sites = ("native_pop_id", "native_put_id", "w23_band_forward", "w23_band_publish",
             "w23_band_publish", "native_empty_diag")
    for i, name in enumerate(sites):
        off = 2 + 10 * i
        tail = name == "native_empty_diag"  # exercise an AUIPC/JALR with rd=x0, not a linking call
        text = edit(text, off, long_jump(w.BODY + off, EXTERNAL[name], 0 if tail else 1, 6 if tail else 1))
    sections = (w.Section(".outer_entry", w.PUBLIC, jal(w.PUBLIC, w.DISPATCH)),
                w.Section(".outer_dispatch", w.DISPATCH, dispatch), w.Section(".outer_text", w.BODY, text))
    functions = tuple(w.Symbol(f, s.pc, len(s.data), s.name, "STT_FUNC") for f, s in
                      zip(("w24_public_rx", "w24_dispatch", "w24_rx_service"), sections))
    absolutes = tuple(w.Symbol(n, pc, 0, "SHN_ABS", "STT_NOTYPE") for n, pc in EXTERNAL.items())
    child = parent
    for s in sections:
        child = edit(child, s.pc - w.BASE, s.data)
    return w.Pair(parent, raw_data(parent), child, raw_data(child)), w.Linked(sections, functions + absolutes)


def synthetic_elf(image):
    """Encode the fixture's independent ELF32 section and symbol tables in memory."""
    def strings(items):
        names, offsets = bytearray(b"\0"), {}
        for name in items:
            offsets[name] = len(names)
            names.extend(name.encode("ascii") + b"\0")
        return bytes(names), offsets

    indices = {s.name: i for i, s in enumerate(image.sections, 1)}
    entries = [(s.name, 1, s.flags, s.pc, s.data, 0, 0, 0) for s in image.sections]
    strings_data, st_names = strings(s.name for s in image.symbols)
    symbol_data = bytes(16)  # required null symbol
    for s in image.symbols:
        shndx = 0xfff1 if s.section == "SHN_ABS" else indices[s.section]
        info = 0x12 if s.kind == "STT_FUNC" else 0x10
        symbol_data += pack("<IIIBBH", st_names[s.name], s.pc, s.size, info, 0, shndx)
    entries += [(".symtab", 2, 0, 0, symbol_data, len(entries) + 2, 1, 16),
                (".strtab", 3, 0, 0, strings_data, 0, 0, 0)]
    sh_strings, sh_names = strings([e[0] for e in entries] + [".shstrtab"])
    entries.append((".shstrtab", 3, 0, 0, sh_strings, 0, 0, 0))
    blob, headers = bytearray(52), bytearray(40)  # null section header
    for name, kind, flags, pc, data, link, info, entsize in entries:
        blob.extend(bytes(-len(blob) % 4))
        headers.extend(pack("<10I", sh_names[name], kind, flags, pc, len(blob), len(data), link, info, 4, entsize))
        blob.extend(data)
    blob.extend(bytes(-len(blob) % 4))
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    blob[:52] = pack("<16sHHIIIIIHHHHHH", ident, 2, 243, 1, w.PUBLIC, 0, len(blob), 1,
                     52, 0, 0, 40, len(entries) + 1, len(entries))
    return bytes(blob + headers)


class Refusals(unittest.TestCase):
    def refuses(self, check, func, *args):
        with self.assertRaises(w.ValidationError) as ctx:
            func(*args)
        self.assertEqual(ctx.exception.check, check)


class CompareTests(Refusals):
    @classmethod
    def setUpClass(cls):
        cls.pair, cls.image = fixture()

    def child_edit(self, pc, patch, sync=False):
        code = edit(self.pair.child_code, pc - w.BASE, patch)
        pair = replace(self.pair, child_code=code, child_data=raw_data(code))
        image = self.image
        if sync:
            image = replace(image, sections=tuple(replace(s, data=code[s.pc - w.BASE:s.pc - w.BASE + len(s.data)])
                                                  for s in image.sections))
        return pair, image

    def test_exact_three_sections_and_proven_links(self):
        r = w.compare_delta(self.pair, self.image)
        self.assertEqual({n: (s["pc"], s["bytes"], s["flags"]) for n, s in r["sections"].items()},
                         {".outer_entry": (0x84009da4, 4, 6), ".outer_dispatch": (0x84058800, 20, 6),
                          ".outer_text": (0x84058814, 490, 6)})
        self.assertEqual(r["source_selectors"], [0, 1])
        self.assertEqual([(e["pc"], e["rd"], e["target"], e["link"]) for e in r["caller_edges"]],
                         [(0x8400ED8E, 1, 0x84009DA4, 0x8400ED92), (0x8400EDD8, 1, 0x84009DA4, 0x8400EDDC)])
        self.assertEqual({e["pc"]: e["target"] for e in r["band_edges"]}, BAND)
        publish = [c for c in r["helper_calls"] if c["symbol"] == "w23_band_publish"]
        self.assertEqual([(c["pc"], c["jump_pc"], c["link"], c["target"]) for c in publish],
                         [(w.BODY + i, w.BODY + i + 4, w.BODY + i + 8, 0x84057200) for i in (32, 42)])
        for c in r["helper_calls"]:
            self.assertEqual(c["target"], EXTERNAL[c["symbol"]])
            self.assertEqual(c["encoding"], "AUIPC/JALR")
        self.assertIsNone(r["helper_calls"][-1]["link"])
        self.assertEqual(r["code"]["outside_sections_bytes"], len(self.pair.parent_code) - 514)
        self.assertGreater(r["code"]["changed_bytes"], 0)
        self.assertEqual(r["raw_data"]["compared_outside_sha_bytes"], len(self.pair.child_data) - 32)

    def test_missing_merged_duplicate_moved_or_writable_section(self):
        e, d, t = self.image.sections
        for sections in ((e, t), (e, replace(d, data=d.data + t.data)), (e, d, d, t), (e, d, replace(t, pc=t.pc + 2)),
                         (e, d, replace(t, flags=7)), (e, d, replace(t, data=t.data[:-2])),
                         (e, d, t, w.Section(".extra", w.LIMIT, b"\1\0"))):
            with self.subTest(section_names=[s.name for s in sections]):
                self.refuses("elf.sections", w.compare_delta, self.pair, replace(self.image, sections=sections))

    def test_wrong_absolute_and_function_section(self):
        symbols = self.image.symbols
        for bad in (symbols[1:], (replace(symbols[0], section=".outer_dispatch"), *symbols[1:]),
                    (*symbols[:-1], replace(symbols[-1], pc=w.PUBLIC)),
                    (*symbols[:-1], replace(symbols[-1], section=".outer_text")), (*symbols, symbols[-1])):
            self.refuses("elf.symbol", w.compare_delta, self.pair, replace(self.image, symbols=bad))

    def test_parent_page_checked_before_any_overlay(self):
        p = flip(self.pair.parent_code, w.LIMIT - w.BASE - 1)
        self.refuses("code.free_page", w.compare_delta, replace(self.pair, parent_code=p, parent_data=raw_data(p)), self.image)
        self.refuses("code.length", w.compare_delta, replace(self.pair, child_code=self.pair.child_code[:-1]), self.image)

    def test_redigested_child_mutations_outside_allowed_bytes(self):
        for pc, check in ((w.PUBLIC + 4, "code.unchanged"), (w.BODY + 490, "code.unchanged"), (w.LIMIT, "code.unchanged"),
                          (CALLERS[0], "code.caller"), (CALLERS[1], "code.caller"), (0x84009F58, "code.band_edge"),
                          (0x84057400, "code.retained"), (0x84057200, "code.retained"), (2214653054, "code.retained")):
            with self.subTest(pc=hex(pc)):
                off = pc - w.BASE
                trial = flip(self.pair.child_code, off)
                self.refuses(check, w.compare_delta, replace(self.pair, child_code=trial, child_data=raw_data(trial)), self.image)
        self.refuses("code.overlay", w.compare_delta, *self.child_edit(w.BODY, b"\1"))

    def test_caller_must_link_to_public_even_if_identical_in_both_codes(self):
        pc = CALLERS[0]
        for instr in (jal(pc, w.DISPATCH, 1), jal(pc, w.PUBLIC, 0)):
            trial, _ = self.child_edit(pc, instr)
            p = edit(trial.parent_code, pc - w.BASE, instr)
            self.refuses("code.caller", w.compare_delta, replace(trial, parent_code=p, parent_data=raw_data(p)), self.image)

    def test_dispatch_rejects_wrong_selector_replay_and_rejoin(self):
        for pc, patch, check in ((w.PUBLIC, jal(w.PUBLIC, w.DISPATCH, 1), "gate.public"),
                                 (w.DISPATCH, pack("<I", 0x00252713), "gate.selector"),
                                 (w.DISPATCH + 12, b"\x01", "gate.selector"),
                                 (w.DISPATCH + 16, jal(w.DISPATCH + 16, w.PUBLIC), "gate.selector")):
            with self.subTest(pc=hex(pc)):
                self.refuses(check, w.compare_delta, *self.child_edit(pc, patch, sync=True))

    def test_nonrelaxed_helpers_and_two_distinct_publish_sites(self):
        pc = w.BODY + 42  # second publish site at a two-byte (not four-byte) boundary
        publish = 0x84057200
        for patch, check in ((long_jump(pc, publish + 2), "helper.target"),
                             (long_jump(pc, publish, rd=5), "helper.target"),
                             (jal(pc, publish, 1), "helper.target"),
                             (long_jump(pc, 0x84057400), "helper.count")):
            self.refuses(check, w.compare_delta, *self.child_edit(pc, patch, sync=True))
        self.refuses("helper.instruction", w.compare_delta, *self.child_edit(w.BODY + 488, b"\x13\x00", sync=True))

    def test_raw_data_mixing_and_prefix_suffix_edits(self):
        p = self.pair
        cases = ((replace(p, child_data=p.parent_data), "data.code_sha"),
                 (replace(p, parent_data=p.child_data), "data.code_sha"),
                 (replace(p, child_data=flip(p.child_data, 25664)), "data.code_sha"),
                 (replace(p, child_data=flip(p.child_data, 25663)), "data.unchanged"),
                 (replace(p, child_data=flip(p.child_data, len(p.child_data) - 1)), "data.unchanged"),
                 (replace(p, child_data=p.child_data[:-1]), "data.length"),
                 (replace(p, parent_data=bytes(25695), child_data=bytes(25695)), "data.length"))
        for trial, check in cases:
            self.refuses(check, w.compare_delta, trial, self.image)

    def test_controls_execute_comparison_and_report_checks(self):
        r = w.compare_delta(self.pair, self.image)
        ledger = w._negative_controls(self.pair, self.image, r)
        labels = {item["name"]: item for item in ledger}
        self.assertGreater(len(labels), 0)
        self.assertEqual(len(labels), len(ledger))
        for name in ("publisher-target", "second-publisher-target"):
            self.assertEqual(labels[name]["rejected_by"], "helper.target")
            self.assertTrue(labels[name]["redigested"])
        self.assertEqual(labels["data-suffix"]["rejected_by"], "data.unchanged")
        self.refuses("input.env", w.actual_inputs, {})


@unittest.skipUnless(find_spec("elftools"), "ELF-specific tests require pyelftools")
class ElfAndPinTests(Refusals):
    @classmethod
    def setUpClass(cls):
        pair, cls.image = fixture()
        cls.inputs = w.Inputs(pair, synthetic_elf(cls.image), b'{"synthetic": "manifest"}', b'{"synthetic": "lock"}')
        # Trusted fixture expectations constructed once, not updated from negative candidates.
        cls.expected = w.Pins(*(sha256(blob).hexdigest() for blob in
                                (pair.parent_code, pair.parent_data, pair.child_code, pair.child_data,
                                 cls.inputs.elf, cls.inputs.manifest, cls.inputs.source_lock)),
                              sections=tuple((s.name, sha256(s.data).hexdigest()) for s in cls.image.sections))

    def test_elf_extraction_and_strict_api(self):
        self.assertEqual(w.read_w24_elf(self.inputs.elf), self.image)
        r = w.validate_pair(self.inputs, self.expected)
        self.assertEqual(r["sha256"]["elf"], self.expected.elf)
        self.assertEqual(r["sha256"]["child_data"], self.expected.child_data)
        self.assertEqual(r["sha256"]["manifest"], self.expected.manifest)
        self.assertEqual(r["sha256"]["source_lock"], self.expected.source_lock)
        json.dumps(r, allow_nan=False)

    def test_full_file_and_individual_section_pins(self):
        for name in ("elf", "manifest", "source_lock"):
            self.refuses(f"pin.{name}", w.validate_pair,
                         replace(self.inputs, **{name: getattr(self.inputs, name) + b"\0"}), self.expected)
        for name in ("parent_code", "parent_data", "child_code", "child_data"):
            blob = getattr(self.inputs.pair, name)
            self.refuses(f"pin.{name}", w.validate_pair,
                         replace(self.inputs, pair=replace(self.inputs.pair, **{name: flip(blob, 0)})), self.expected)
        pins = self.expected.sections
        self.refuses("pin.sections", w.validate_pair, self.inputs, replace(self.expected, sections=pins[:-1]))
        self.refuses("pin.section.outer_text", w.validate_pair, self.inputs,
                     replace(self.expected, sections=pins[:-1] + ((".outer_text", "0" * 64),)))

    def test_bad_headers_sections_and_symbol_indices_from_elf(self):
        elf = self.inputs.elf
        for bad in (edit(elf, 16, pack("<H", 3)), edit(elf, 24, pack("<I", w.DISPATCH))):
            self.refuses("elf.header", w.read_w24_elf, bad)
        e, d, t = self.image.sections
        self.refuses("elf.sections", w.read_w24_elf,
                     synthetic_elf(replace(self.image, sections=(e, d, replace(t, flags=7)))))
        self.refuses("elf.sections", w.read_w24_elf,
                     synthetic_elf(replace(self.image, sections=(e, d, t, w.Section(".orphan", w.LIMIT, b"\1\0")))))
        f, *rest = self.image.symbols
        self.refuses("elf.symbol", w.read_w24_elf,
                     synthetic_elf(replace(self.image, symbols=(replace(f, section=".outer_dispatch"), *rest))))


@unittest.skipUnless(all(os.environ.get(n) for n in w.ACTUAL_ENV), "set all W24_* paths for the actual offline check")
class ActualArtifactTests(Refusals):
    def test_actual_inputs(self):
        r = w.actual_inputs()
        self.assertEqual(r["status"], "tested")
        self.assertEqual(r["caller_links"], {"0x8400ed8e": "0x8400ed92", "0x8400edd8": "0x8400eddc"})
        self.assertEqual({name: s["bytes"] for name, s in r["sections"].items()},
                         {".outer_entry": 4, ".outer_dispatch": 20, ".outer_text": 490})
        publish = [c for c in r["helper_calls"] if c["symbol"] == "w23_band_publish"]
        self.assertEqual(len({c["pc"] for c in publish}), 2)
        self.assertTrue(all(c["target"] == 0x84057200 and c["encoding"] == "AUIPC/JALR" for c in publish))
        self.assertGreaterEqual(r["helper_counts"]["w23_band_forward"], 1)
        self.assertEqual(r["sha256"]["elf"], "39b2d1a1d206e04f03f0f2cd4ee898028b7eeb0deca205747e932ad2dc1e1aa5")
        self.assertEqual(r["sha256"]["child_data"], "0dfb58aed3de4d9e5aeb3bb319a63f26f0baf115cd573b99ba5bea6fef6f7d50")
        self.assertEqual(r["raw_data"]["bytes"], Path(os.environ["W24_CHILD_DATA"]).stat().st_size)
        self.assertEqual(r["raw_data"]["child_code_sha"], r["sha256"]["child_code"])
        self.assertGreater(r["negative_control_count"], 0)
        self.assertEqual(r["negative_control_count"], len(r["negative_controls"]))
        self.assertTrue(any(c["redigested"] for c in r["negative_controls"]))
        json.dumps(r, allow_nan=False)

    def test_actual_wrong_pin_inputs(self):
        for key, wrong, check in (("W24_MANIFEST", "W24_SOURCE_LOCK", "pin.manifest"),
                                  ("W24_SOURCE_LOCK", "W24_MANIFEST", "pin.source_lock"),
                                  ("W24_PARENT_DATA", "W24_CHILD_DATA", "pin.parent_data"),
                                  ("W24_CHILD_CODE", "W24_PARENT_CODE", "pin.child_code")):
            with self.subTest(key=key):
                env = dict(os.environ)
                env[key] = env[wrong]
                self.refuses(check, w.actual_inputs, env)


if __name__ == "__main__":
    unittest.main()
