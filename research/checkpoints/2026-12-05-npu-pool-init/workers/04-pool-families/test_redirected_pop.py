"""Static inherited-pop checks: synthetic by default, actual CODE opt-in."""
import hashlib
import os
import unittest
from unittest.mock import patch

import actual_families as a
import w26_families as f
from test_actual_families import local_parent


# Independent vectors from s15 (not built with the adapter's JAL encoder).
BASE = 0x84000000
ENTRY, END = 0x84004D80, 0x84004E1C
HOOKS = (
    (ENTRY, "npu_emulation_packet_entry", "411117d58fba", "6fb057550100", 0x84080AD4),
    (0x84004D92, "npu_emulation_desc10_packet_guard", "97d68fba", "6f10ed49", 0x840D6230),
)
MANIFEST = "52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54"


def hooks_record():
    return dict(manifest=MANIFEST, hooks=[
        dict(site=site, symbol=symbol, before=before, after=after, target=target, rd=0)
        for site, symbol, before, after, target in HOOKS
    ])


def redirected_fixture():
    # Ends well before either destination. The validator must not follow them.
    raw = local_parent()
    for site, _, _, after, _ in HOOKS:
        blob = bytes.fromhex(after)
        at = site - BASE
        raw[at:at + len(blob)] = blob
    return raw


def check_report(test, report, images):
    pop = report["secondary_pop"]
    test.assertEqual((pop["status"], pop["path"], pop["disposition"]),
                     ("redirected", f.SELECTED_REDIRECT, "quarantined"))
    test.assertEqual(pop["checked_images"], images)
    test.assertIs(pop["remainder_matches_native_listing"], True)
    test.assertEqual({k: pop[k] for k in ("manifest", "hooks")}, hooks_record())
    test.assertEqual(pop["native_reference"], dict(
        scope="historical_listing_only", source="s7:37-89", entry=ENTRY,
        slot="gp+0x7e0", cursors=["0x3e901ba4", "gp+0x7d8"],
        descriptor="0x3e901b9c", wrap_operand=0x4000,
    ))
    secondary = report["families"][f.SECONDARY]
    test.assertEqual(secondary["parent_matches"], ["boot.secondary", "reinit.secondary", "secondary.put"])
    test.assertNotIn("pop", secondary["public"])
    test.assertNotIn("pop", secondary["descriptors"])
    test.assertIsNone(secondary["listed_wrap_operand"])


class RedirectedPopTests(unittest.TestCase):
    def test_exact_two_spans_are_not_a_native_path(self):
        native = local_parent()
        for site, _, old, _, _ in HOOKS:
            at = site - BASE
            self.assertEqual(native[at:at + len(old)//2].hex(), old)
        native_matches = a._matched_listings(native)
        raw = redirected_fixture()
        matched = a._matched_listings(raw, redirected_secondary=True)
        self.assertEqual(matched, native_matches - {"secondary.pop"})
        with self.assertRaisesRegex(ValueError, r"Parent secondary\.pop does not match"):
            a._matched_listings(raw)
        check_report(self, a._report(matched, 0, False, secondary_redirect_images=("parent",)), ["parent"])
        refs = {ref.name: ref.facts for ref in f.REFERENCE_SITES}
        selected = f.Observation(f.SELECTED_REDIRECT, refs["secondary.pop"])
        self.assertEqual(f.classify_site(selected).status, "quarantined")
        obs = [f.Observation(f.ORIGINAL, refs[s]) for s in matched] + [selected]
        self.assertEqual(f.classify_claim(obs, f.SECONDARY, "wrap_operand", 0x4000).status, "unresolved")
        self.assertEqual(f.classify_claim(obs, f.SECONDARY, "initial_fill", 0x4000).status, "supported")

    def test_every_local_byte_is_significant(self):
        raw = redirected_fixture()
        replacements = {at: site for site, _, _, after, _ in HOOKS
                        for at in range(site, site + len(after)//2)}
        for pc in range(ENTRY, END):
            bad = raw.copy()
            bad[pc - BASE] ^= 1
            message = (f"replacement at {replacements[pc]:#x}" if pc in replacements
                       else "outside s15 spans")
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(ValueError, message):
                a._check_secondary_pop(bad, "Fixture")
        for site, *_ in HOOKS:
            bad = raw.copy()
            bad[site - BASE] ^= 0x80  # change rd to x1, leaving the destination unchanged
            with self.subTest(site=hex(site)), self.assertRaisesRegex(ValueError, f"replacement at {site:#x}"):
                a._check_secondary_pop(bad, "Fixture")

    def test_each_pinned_input_requires_each_span(self):
        raw = redirected_fixture()
        raw.extend(bytes(0x59800 - len(raw)))
        good = bytes(raw)
        for index, label in enumerate(("Parent", "Child", "Selected export")):
            for site, _, before, _, _ in HOOKS:
                bad = raw.copy()
                old, at = bytes.fromhex(before), site - BASE
                bad[at:at + len(old)] = old  # only the other patch is present
                images = [good, good, good]
                images[index] = bytes(bad)
                parent, child, selected = images
                pins = dict(zip(("PARENT_SHA256", "CHILD_SHA256", "SELECTED_SHA256"),
                                (hashlib.sha256(image).hexdigest() for image in images)))
                # Test-only pins on synthetic buffers; the listing checks must
                # refuse before the unrelated W26 delta check can run.
                with self.subTest(image=label, site=hex(site)), patch.multiple(a, **pins):
                    with self.assertRaisesRegex(ValueError, rf"{label} secondary\.pop replacement at {site:#x}"):
                        a.verify_images(parent, child, selected=selected)

    def test_untrusted_metadata_cannot_move_or_redefine_a_span(self):
        a._check_secondary_hooks_record(hooks_record())
        for change in (
            lambda r: r.update(manifest="0" * 64),
            lambda r: r["hooks"].pop(),
            lambda r: r["hooks"].reverse(),
            lambda r: r["hooks"][0].update(before="00" * 6),
            lambda r: r["hooks"][0].update(after="6fb057550000"),
            lambda r: r["hooks"][1].update(site=ENTRY),
            lambda r: r["hooks"][1].update(target=0x840D6232),
            lambda r: r["hooks"][1].update(rd=1),
            lambda r: r["hooks"][1].update(rd=False),  # false is not an integer field here
        ):
            record = hooks_record()
            change(record)
            with self.subTest(record=record), self.assertRaisesRegex(ValueError, "pinned s15"):
                a._check_secondary_hooks_record(record)


@unittest.skipUnless(os.environ.get("W26_ACTUAL") == "1", "only with the approved local CODE paths")
class ActualRedirectedPopTests(unittest.TestCase):
    def test_actual_inputs_quarantine_inherited_pop(self):
        report = a.actual_inputs()
        images = ["parent", "child"]
        if "W26_SELECTED_CODE" in os.environ:
            images.append("selected")
            self.assertEqual(report["selected_code"],
                             "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b")
        else:
            self.assertNotIn("selected_code", report)
        check_report(self, report, images)
        self.assertIs(report["secondary_hooks_file_checked"], "W26_HERE" in os.environ or "W26_ROOT" in os.environ)


if __name__ == "__main__":
    unittest.main()
