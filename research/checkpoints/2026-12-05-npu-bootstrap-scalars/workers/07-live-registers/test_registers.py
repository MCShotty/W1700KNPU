"""Unit tests on metadata copies only. Positional fixtures are not a wire schema
or substitutes for the host's paired W30 measurements. No firmware is run.
"""

import json
import os
import tempfile
import unittest
from dataclasses import astuple, replace
from pathlib import Path
from unittest.mock import patch

from registers import (Cut, EvidenceError, FlagAccess, Image, LoggerRun,
                       ReturnEdge, Window, check, verify)


def _set(gpr, *assignments):
    words = list(gpr)
    for register, value in assignments:
        words[register] = value
    return tuple(words)


def _state(seed, link, *assignments):
    return _set(tuple(seed + i * 0x10101 for i in range(32)),
                (0, 0), (1, link), *assignments)


def _image():
    # Site PCs and semantic operands come from s1/s3/s4, links from s2/s4.
    # Other register words and event ordinals here are entirely synthetic.
    flag, setter_link, band_link = 0x3E902A78, 0x8400FF18, 0x8400FF94
    log_link = 0x8400DB0A
    band = _state(1, band_link, (12, 0x2000))
    store = _state(2, setter_link, (10, 0), (15, flag + 0x58))
    first = _state(3, setter_link, (15, flag + 0x64))
    second = _state(4, log_link, (8, flag))
    third = _set(second, (15, 0))

    def window(pc, before, after, *events):
        return Window(Cut(pc, before), Cut(pc + 4, after), events)

    return Image({
        "band": window(0x8400DCC2, band, _set(band, (12, 0x232B))),
        "store": window(0x8400DAD4, store, store, FlagAccess(4, True, flag, 1, 0)),
        "first": window(0x8400DAE0, first, _set(first, (15, 0)), FlagAccess(7, False, flag, 1, 0)),
        "second": window(0x8400DB0A, second, third, FlagAccess(24, False, flag, 1, 0)),
        "third": window(0x8400DB0E, third, third, FlagAccess(25, False, flag, 1, 0)),
    }, LoggerRun(0x8400DCD6, 0x840048F4, band_link, band_link, 0x232B),
       LoggerRun(0x8400DB06, 0x840048F4, log_link, log_link),
       ReturnEdge(0x8400DB1E, setter_link))


def _window(image, site, **updates):
    return replace(image, windows={**image.windows, site: replace(image.windows[site], **updates)})


def _reg(cut, register, value):
    return replace(cut, gpr=_set(cut.gpr, (register, value)))


def _both(change):
    return change(_image()), change(_image())


def _fixture_adapter(document):
    """Test-only positional decoding, not a hypothesis about private field names."""
    def image(row):
        windows, band, force, returned = row
        return Image({site: Window(Cut(entry[0], tuple(entry[1])),
                                   Cut(rejoin[0], tuple(rejoin[1])),
                                   tuple(FlagAccess(*event) for event in events))
                      for site, (entry, rejoin, events) in windows.items()},
                     LoggerRun(*band), LoggerRun(*force), ReturnEdge(*returned))
    reference, candidate = document
    return image(reference), image(candidate)


class RegisterTests(unittest.TestCase):
    def test_private_json_and_non_abi_preserved_register_mutations(self):
        reference = _image()
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "test-only.json"
            with patch.dict(os.environ, {"W30_REGISTERS": str(receipt)}):
                def run(candidate):
                    receipt.write_text(json.dumps([astuple(reference), astuple(candidate)]),
                                       encoding="utf-8")
                    return check(_fixture_adapter)

                self.assertEqual(json.loads(json.dumps(run(_image()))), {
                    "replacement_sites": 5, "cut_pairs": 10, "register_pairs": 320,
                    "adjacent_cut_pairs": 2, "absolute_return_provenance_checked": True,
                    "byte_and_line_effects_checked": True,
                })
                # x5/t0 is caller-clobbered. Changing both cuts of the same
                # window also leaves its within-image instruction effect valid.
                for phases in (("entry",), ("rejoin",), ("entry", "rejoin")):
                    with self.subTest(phases=phases):
                        candidate = _image()
                        span = candidate.windows["first"]
                        updates = {phase: _reg(getattr(span, phase), 5, getattr(span, phase).gpr[5] ^ 1)
                                   for phase in phases}
                        with self.assertRaisesRegex(EvidenceError, f"^first {phases[0]}: x5 mismatch$"):
                            run(_window(candidate, "first", **updates))

    def test_adjacent_shared_pc_requires_same_words_in_each_image(self):
        def change(image):
            third = image.windows["third"]
            return _window(image, "third", entry=_reg(third.entry, 31, 7),
                           rejoin=_reg(third.rejoin, 31, 7))

        with self.assertRaisesRegex(EvidenceError, "second rejoin / third entry: x31 mismatch"):
            verify(*_both(change))

    def test_absolute_ra_at_cuts_even_when_images_agree(self):
        cases = ((('band',), 0x8400FF18), (('store', 'first'), 0x8400FF94),
                 (('second', 'third'), 0x8400FF18))
        for sites, wrong_link in cases:
            def change(image):
                for site in sites:
                    span = image.windows[site]
                    image = _window(image, site, entry=_reg(span.entry, 1, wrong_link),
                                    rejoin=_reg(span.rejoin, 1, wrong_link))
                return image

            with self.subTest(site=sites[0]):
                with self.assertRaisesRegex(EvidenceError, f"{sites[0]} entry: wrong ra provenance"):
                    verify(*_both(change))

    def test_measured_return_targets_not_substituted_for_each_other(self):
        cases = (
            ("setter_return", "target_pc", 0x8400FF94, "setter return: wrong observed target"),
            ("setter_return", "source_pc", 0x8400DCD6, "setter return: wrong RET source"),
            ("band_logger", "resume_pc", 0x8400FF18, "band terminal logger: wrong observed resume PC"),
            ("band_logger", "entry_ra", 0x8400DB0A, "band terminal logger: wrong entry ra provenance"),
            ("force_logger", "resume_pc", 0x8400FF18, "force nested logger: wrong observed resume PC"),
        )
        for name, field, bad, message in cases:
            def change(image):
                return replace(image, **{name: replace(getattr(image, name), **{field: bad})})

            with self.subTest(path=name, field=field), self.assertRaisesRegex(EvidenceError, message):
                verify(*_both(change))

    def test_zero_effect_does_not_excuse_wrong_width(self):
        for site in ("store", "first", "second", "third"):
            def change(image):
                event = image.windows[site].accesses[0]
                return _window(image, site, accesses=(replace(event, width_bytes=4),))

            with self.subTest(site=site), self.assertRaisesRegex(EvidenceError, f"{site}: wrong flag width"):
                verify(*_both(change))

    def test_second_read_cannot_be_reused_as_third(self):
        def change(image):
            return _window(image, "third", accesses=image.windows["second"].accesses)

        with self.assertRaisesRegex(EvidenceError, "third: flag access is not a distinct"):
            verify(*_both(change))

    def test_full_width_unsigned_read_result_and_band_line(self):
        for site, register, wrong_word in (("first", 15, 0x100), ("band", 12, 0x2000)):
            def change(image):
                return _window(image, site, rejoin=_reg(image.windows[site].rejoin, register, wrong_word))

            with self.subTest(site=site), self.assertRaisesRegex(EvidenceError, f"{site} instruction effect"):
                verify(*_both(change))
        with self.assertRaisesRegex(EvidenceError, "band terminal logger: wrong diagnostic line"):
            verify(*_both(lambda im: replace(im, band_logger=replace(im.band_logger, entry_a2=0x232A))))

    def test_cut_geometry_and_rv32_shape_are_not_inferred(self):
        cases = (
            ("wrong cut PC", lambda cut: replace(cut, pc=cut.pc + 2)),
            ("expected exactly 32 GPR words", lambda cut: replace(cut, gpr=cut.gpr[:-1])),
            ("expected exactly 32 GPR words", lambda cut: replace(cut, gpr=cut.gpr + (0,))),
            ("invalid RV32 word x31", lambda cut: _reg(cut, 31, 1 << 32)),
            ("invalid RV32 word x31", lambda cut: _reg(cut, 31, True)),
            ("x0 is not zero", lambda cut: _reg(cut, 0, 1)),
        )
        for message, mutate_cut in cases:
            def change(image):
                return _window(image, "band", entry=mutate_cut(image.windows["band"].entry))

            with self.subTest(fault=message), self.assertRaisesRegex(EvidenceError, message):
                verify(*_both(change))

    def test_no_default_mapping_or_duplicate_key_acceptance(self):
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "test-only.json"
            receipt.write_text('{"fixture-only":0,"fixture-only":1}', encoding="utf-8")
            with patch.dict(os.environ, {"W30_REGISTERS": str(receipt)}):
                with self.assertRaisesRegex(EvidenceError, "measured W30_REGISTERS adapter is required"):
                    check()
                with self.assertRaisesRegex(EvidenceError, "^cannot read valid W30_REGISTERS private JSON$"):
                    check(lambda _: (_image(), _image()))


if __name__ == "__main__":
    unittest.main()
