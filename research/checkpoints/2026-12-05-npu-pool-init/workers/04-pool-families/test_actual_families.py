"""Synthetic checks by default; actual file input is explicitly opt-in."""
import hashlib
import json
import os
from pathlib import Path
import re
import unittest

import actual_families as a


# Independent fixed-PC vectors from s2-s3 / s10-s11. All PCs below are offsets
# in synthetic buffers corresponding to raw offset zero at 0x84000000.
LOOPS = (
    # old SH, old bytes, new no-link word, rejoin, route tail, tail word
    (0x4ed2, "2310f500", "6f40e512", 0x4ede, 0x5909c, "6fb03ae4"),
    (0x4ef6, "2310f500", "6f40a51a", 0x4f02, 0x5913c, "6fb07adc"),
    (0x4f1e, "23900700", "6f402522", 0x4f28, 0x591dc, "6fb0dad4"),
    (0x4e42, "2310f700", "6f40e539", 0x4e4e, 0x59280, "6fb0fabc"),
)


def local_parent():
    """Private synthetic buffer to exercise the listing matcher, not a raw pin."""
    raw = bytearray(0x4f50)
    for _, pc, end, body, ret in a._LISTINGS:
        raw[pc - 0x84000000:end - 0x84000000] = body
        if ret:
            at = end - 0x84000000
            raw[at:at + 2] = b"\x82\x80"
    return raw


class ListingTests(unittest.TestCase):
    def test_assembly_reference_filename_and_exact_sh_rejoins(self):
        asm = Path(__file__).with_name("w26_family_anchors.S").read_text(encoding="utf-8")
        equates = dict(re.findall(r"^\.equ\s+(W26_\w+),\s+(0x[0-9a-f]+)$", asm, re.MULTILINE))
        for role, (sh, _, _, rejoin, _, _) in zip(("SECONDARY", "REGULAR", "SCRATCH", "REINIT"), LOOPS):
            self.assertEqual(int(equates[f"W26_{role}_SH"], 16), 0x84000000 + sh)
            self.assertEqual(int(equates[f"W26_{role}_REJOIN"], 16), 0x84000000 + rejoin)

    def test_template_offsets_and_code_roles(self):
        raw = local_parent()
        for pc, old, _, _, _, _ in LOOPS:
            self.assertEqual(raw[pc:pc + 4].hex(), old)
        for pc, word in ((0x4ed0, "1167"), (0x4ef4, "1d67"), (0x4e3e, "9166"),
                         (0x4f1a, "3967"), (0x4eca, "23a0a17e"), (0x4eee, "23aea17c"),
                         (0x4bae, "93878181"), (0x4c4e, "13878181"), (0x4c90, "1387c17d")):
            with self.subTest(pc=hex(pc)):
                self.assertEqual(raw[pc:pc + len(word)//2].hex(), word)
        self.assertEqual(a._matched_listings(raw), {
            "boot.secondary", "boot.regular", "boot.scratch", "boot.1d", "reinit.secondary",
            "regular.put", "regular.pop", "secondary.put", "secondary.pop",
        })

    def test_transposed_raw_counts_do_not_bind(self):
        raw = local_parent()
        raw[0x4ed0:0x4ed2], raw[0x4ef4:0x4ef6] = raw[0x4ef4:0x4ef6], raw[0x4ed0:0x4ed2]
        with self.assertRaisesRegex(ValueError, "Parent boot does not match"):
            a._matched_listings(raw)
        raw = local_parent()
        raw[0x4e3e:0x4e40] = bytes.fromhex("9d66")  # c.lui a3,7, not a new table role
        with self.assertRaisesRegex(ValueError, "Parent reinit.secondary does not match"):
            a._matched_listings(raw)

    def test_nonmatching_carried_put_is_not_promoted(self):
        raw = local_parent()
        raw[0x4be8] ^= 4  # invented nonmatch; tests refusal, no actual W25 detour implied
        matched = a._matched_listings(raw)
        self.assertNotIn("regular.put", matched)
        self.assertIn("regular.pop", matched)
        report = a._report(matched, 0, False)  # formatting/classification only, not image proof
        self.assertEqual(report["regular_put"]["status"], "quarantined")
        regular = report["families"]["regular_w25"]
        self.assertEqual(regular["parent_matches"], ["boot.regular", "regular.pop"])
        self.assertEqual(regular["initial_halfwords"], 0x7000)
        self.assertEqual(report["families"]["w20_106"]["parent_matches"], [])
        self.assertEqual(set(report["unresolved"]), {"runtime_capacity", "live_configuration", "alias", "physical_ring"})


class PairCheckTests(unittest.TestCase):
    def pair(self):
        # Use the observed projection as a well-shaped record; alter fields
        # below without granting authority to the substitute metadata.
        return dict(build=a._approved_build(), physical=False, production_selected=False,
                    loader={"production_selected": False})

    def test_pair_projection_rejects_changed_roles_pins_and_selection(self):
        a._check_pair(self.pair())
        for key, new in (("code", "0" * 64), ("parent_code", a.CHILD_SHA256),
                         ("different_code_bytes", 670.0)):
            pair = self.pair()
            pair["build"][key] = new
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                a._check_pair(pair)
        pair = self.pair()
        small, regular = (pair["build"]["loops"][k] for k in ("small", "regular"))
        small["halfwords"], regular["halfwords"] = 0x7000, 0x4000
        with self.assertRaisesRegex(ValueError, "loops"):
            a._check_pair(pair)
        for mutate in (lambda p: p.update(production_selected=True), lambda p: p["loader"].update(production_selected=True),
                       lambda p: p.update(physical=True)):
            pair = self.pair()
            mutate(pair)
            with self.assertRaises(ValueError):
                a._check_pair(pair)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            json.loads('{"build": {}, "build": {}}', object_pairs_hook=a._unique)

    def test_unpinned_inputs_do_not_reach_the_listing_matcher(self):
        raw = bytes(0x59800)
        with self.assertRaisesRegex(ValueError, "W26_PARENT_CODE raw pin"):
            a.verify_images(raw, raw, pair=self.pair())
        pair = self.pair()
        pair["build"]["parent_code"] = hashlib.sha256(raw).hexdigest()
        with self.assertRaisesRegex(ValueError, "build.parent_code differs"):
            a.verify_images(raw, raw, pair=pair)
        with self.assertRaisesRegex(ValueError, "equal, bounded"):
            a.verify_images(raw, raw[1:])

    def test_compare_inside_and_outside_fixed_sections(self):
        sections = ((0x84000003, 2, hashlib.sha256(b"XY").hexdigest()),)
        old, new = b"0123456789", b"012XY56789"
        self.assertEqual(a._check_delta(old, new, sections, 2), 2)
        for changed, message in ((b"Q12XY56789", "outside"), (b"012XY5678Q", "after"),
                                 (b"012XZ56789", "section content")):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, message):
                a._check_delta(old, changed, sections, 2)
        with self.assertRaisesRegex(ValueError, "changed-byte count"):
            a._check_delta(old, new, sections, 3)

    def test_fixed_width_no_link_hooks_and_rejoins(self):
        old, new = bytearray(0x59800), bytearray(0x59800)
        for site, before, after, _, tail, leave in LOOPS:
            old[site:site + 4] = bytes.fromhex(before)
            new[site:site + 4] = bytes.fromhex(after)
            new[tail:tail + 4] = bytes.fromhex(leave)
        a._check_hooks(old, new)
        new[0x4ed2] ^= 0x80  # rd=x1 instead of x0
        with self.assertRaisesRegex(ValueError, "no-link hook"):
            a._check_hooks(old, new)
        new[0x4ed2] ^= 0x80
        new[0x5913c] ^= 0x80
        with self.assertRaisesRegex(ValueError, "no-link rejoin"):
            a._check_hooks(old, new)


@unittest.skipUnless(os.environ.get("W26_ACTUAL") == "1", "only with the two approved local raw CODE paths")
class ActualInputsTests(unittest.TestCase):
    def test_approved_w25_to_w26_pair(self):
        got = a.actual_inputs()
        self.assertEqual(json.loads(json.dumps(got)), got)
        self.assertEqual(got["mode"], "static_CODE_only")
        self.assertIs(got["pair_file_checked"], "W26_HERE" in os.environ or "W26_ROOT" in os.environ)
        self.assertEqual(got["different_code_bytes"], 670)
        self.assertEqual(got["parent_code"], "f1ea9aed72bee4f767030946a6c186f931f7e63993d513aff55117c226d150a1")
        self.assertEqual(got["child_code"], "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a")
        families = got["families"]
        self.assertEqual({k: (v["slot"], v["selector"], v["initial_halfwords"]) for k, v in families.items()}, {
            "regular_w25": ("gp+0x7dc", 0x12, 0x7000),
            "secondary_native": ("gp+0x7e0", 0x8a, 0x4000),
            "w20_106": ("0x3e904634", 0x106, 0x2000),
        })
        regular, secondary, w20 = (families[k] for k in ("regular_w25", "secondary_native", "w20_106"))
        self.assertEqual(regular["listed_wrap_operand"], "gp-0x7e8")
        self.assertEqual(secondary["reinit_halfwords"], 0x4000)
        self.assertEqual(secondary["parent_matches"], ["boot.secondary", "reinit.secondary", "secondary.put"])
        self.assertEqual(w20["basis"], "s8-source-only")
        self.assertEqual(w20["parent_matches"], [])
        self.assertTrue(got["regular_put"]["w25_bytes_retained"])
        if got["regular_put"]["status"] == "quarantined":
            self.assertEqual(regular["parent_matches"], ["boot.regular", "regular.pop"])
        else:
            self.assertEqual(got["regular_put"]["status"], "local_listing_match")
            self.assertEqual(regular["parent_matches"], ["boot.regular", "regular.put", "regular.pop"])
        self.assertEqual(got["quarantined_child_hooks"], {
            role: dict(site=0x84000000 + sh, rejoin=0x84000000 + join)
            for role, (sh, _, _, join, _, _) in zip(
                ("boot.secondary", "boot.regular", "boot.scratch", "reinit.secondary"), LOOPS)
        })
        self.assertEqual(set(got["unresolved"]), {"runtime_capacity", "live_configuration", "alias", "physical_ring"})


if __name__ == "__main__":
    unittest.main()
