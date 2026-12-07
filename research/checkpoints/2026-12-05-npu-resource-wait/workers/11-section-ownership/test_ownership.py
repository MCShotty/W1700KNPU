"""Synthetic static controls; no firmware is executed and no board is contacted."""

from contextlib import redirect_stdout
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import ownership as own

BASE = 0x84000000
BUILDER = 0x84004E76
FIRST, RETRY, DELAY = 0x84004F0A, 0x84004F16, 0x84004F12
ISLAND = 0x8405D000
ENTRY, HOOK = 0x8405402C, 0x8400F5FE
LEGACY = "2026-12-05-npu-id-return"
# Fixture only: c.li, fence rw,rw, c.sw, fence rw,rw, j hook+4.
BODY = bytes.fromhex("0145 0f003003 08c0 0f003003 6fb0abdc")
HOOK_BYTES = bytes.fromhex("6f40f422")  # j ENTRY


def digest(data):
    return hashlib.sha256(data).hexdigest()


def put(image, pc, data):
    start = pc - BASE
    image[start:start + len(data)] = data


def changed(image, pc, data):
    copy = bytearray(image)
    put(copy, pc, data)
    return bytes(copy)


def take(image, pc, count):
    start = pc - BASE
    return image[start:start + count]


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        parent = bytearray(0x5D810)
        self.pointers, marker = {}, 1
        for owner, names in own.OWNERS.items():
            self.pointers[owner] = {}
            for name in names:
                pc, n = (0x84001000 + 16 * marker, 6)
                if owner == own.W28:
                    pc, n = {".setup_builder": (BUILDER, 212), ".setup_leaf": (0x84004CCC, 66),
                             ".setup_routes": (0x8405B000, 952), ".setup_text": (0x8405B3B8, 82)}[name]
                put(parent, pc, bytes([marker]) * n)
                self.pointers[owner][name] = [pc, n]
                marker += 1
        put(parent, FIRST, bytes.fromhex("1c4099e7"))
        put(parent, RETRY, bytes.fromhex("1c40fddb"))
        put(parent, ENTRY, BODY)
        put(parent, HOOK, HOOK_BYTES)
        put(parent, 0x84003100, b"W30 only")
        self.w30 = bytes(parent)
        child = bytearray(parent)
        put(child, FIRST, bytes.fromhex("6f80650f"))  # jal x0, 0x8405d000
        put(child, RETRY, bytes.fromhex("6f80a50e"))
        put(child, ISLAND, bytes.fromhex("0100 8280"))  # inert synthetic island
        self.w31 = bytes(child)
        shipping = bytearray(len(parent))
        put(shipping, ENTRY, BODY)
        put(shipping, HOOK, HOOK_BYTES)
        self.shipping = bytes(shipping)

        old_pins = {owner: {name: digest(take(self.w30, *extent))
                            for name, extent in rows.items()} for owner, rows in self.pointers.items()}
        self.pairs = {owner: {"build": {"sections": deepcopy(rows)}}
                      for owner, rows in self.pointers.items()}
        # Known W28 PAIR shape. The other tables are synthetic address/length controls.
        self.pairs[own.W28]["build"]["sections"] = {
            name: {"pc": pc, "bytes": n, "sha256": old_pins[own.W28][name]}
            for name, (pc, n) in self.pointers[own.W28].items()}
        body_sha, slice_sha = digest(BODY), digest(BODY[2:12])
        self.ordering = {
            "entry": ENTRY, "first_fence": ENTRY + 2, "owner_store": ENTRY + 6,
            "second_fence": ENTRY + 8, "hook": HOOK, "slice_bytes": 10, "body_bytes": 16,
            "physical": False,
            "cohorts": {role: {"code": code, "ordered_body": body_sha, "ordered_slice": slice_sha,
                               "prior_sections": deepcopy(pins)}
                        for role, code, pins in (("parent", digest(b"synthetic W29"), old_pins),
                                                  ("child", digest(self.w30), old_pins),
                                                  ("selected", digest(self.shipping), {}))},
        }
        self.production = {"raw": {"CODE.bin": digest(self.shipping)},
                           "physical": False, "production_selected": False}
        # Use synthetic pins only in this test fixture; the CLI has no pin override.
        pins = patch.multiple(own, W30_SHA256=digest(self.w30), SHIPPING_SHA256=digest(self.shipping),
                              BUILDER_SHA256=old_pins[own.W28][".setup_builder"],
                              RX_BODY_SHA256=body_sha, RX_SLICE_SHA256=slice_sha)
        pins.start()
        self.addCleanup(pins.stop)

    def verify(self, **overrides):
        args = dict(w30=self.w30, w31=self.w31, shipping=self.shipping,
                    ordering=self.ordering, production=self.production, pairs=self.pairs)
        args.update(overrides)
        return own.verify_ownership(**args)

    def test_reports_explicit_w28_before_and_after_and_retains_other_owners(self):
        report = self.verify(w30_sections={".w30_fixture": [0x84003100, 8]})
        supersession = report["w28_setup_builder_supersession"]
        self.assertEqual((supersession["pc"], supersession["bytes"], supersession["retained_bytes"]),
                         (BUILDER, 212, 204))
        self.assertEqual(supersession["spans"], [
            {"pc": FIRST, "offset": 148, "bytes": 4, "target": ISLAND},
            {"pc": RETRY, "offset": 160, "bytes": 4, "target": ISLAND},
        ])
        before, after = take(self.w30, BUILDER, 212), take(self.w31, BUILDER, 212)
        self.assertEqual(supersession["before_w30_sha256"], digest(before))
        self.assertEqual(supersession["after_w31_sha256"], digest(after))
        self.assertNotEqual(digest(before), digest(after))
        self.assertEqual([i for i, (a, b) in enumerate(zip(before, after)) if a != b],
                         [148, 149, 150, 151, 160, 161, 162, 163])
        self.assertEqual(take(self.w30, DELAY, 4), take(self.w31, DELAY, 4))
        older = report["preserved_sections"]
        self.assertEqual(sum(len(older[owner]) for owner in own.OWNERS), 23)
        self.assertNotIn(".setup_builder", older[own.W28])
        self.assertEqual(older["w30"][".w30_fixture"]["sha256"], digest(b"W30 only"))
        self.assertEqual(report["code_sha256"]["shipping"], digest(self.shipping))
        self.assertFalse(report["production_selected"])

    def test_wrong_target_wrong_link_or_one_unmodified_span_fails(self):
        for pc, fragment in ((FIRST, bytes.fromhex("6f80640f")),
                             (FIRST, bytes.fromhex("ef80650f")),
                             (RETRY, take(self.w30, RETRY, 4))):
            with self.subTest(pc=hex(pc), fragment=fragment.hex()):
                with self.assertRaisesRegex(own.VerificationError, "exact JAL x0"):
                    self.verify(w31=changed(self.w31, pc, fragment))

    def test_retained_builder_bytes_including_delay_and_end_are_checked(self):
        for pc in (BUILDER, FIRST - 1, FIRST + 4, DELAY, RETRY + 4, BUILDER + 211):
            with self.subTest(pc=hex(pc)):
                with self.assertRaisesRegex(own.VerificationError, "retained W28"):
                    self.verify(w31=changed(self.w31, pc, b"\xff"))

    def test_no_success_on_missing_or_wrong_checked_pair_addresses(self):
        pc, n = self.pointers[LEGACY][".return_hook"]
        for row, error in (([pc + 2, n], "historical section pin"),
                           ([BASE - 2, n], "outside flat CODE"),
                           ([pc, True], "outside flat CODE"),
                           ([pc, n, 0], "invalid PAIR section extent")):
            with self.subTest(row=row):
                pairs = deepcopy(self.pairs)
                pairs[LEGACY]["build"]["sections"][".return_hook"] = row
                with self.assertRaisesRegex(own.VerificationError, error):
                    self.verify(pairs=pairs)
        for owner in (LEGACY, own.W28):
            with self.subTest(missing=owner):
                with self.assertRaisesRegex(own.VerificationError, "missing or invalid .* PAIR"):
                    self.verify(pairs={k: v for k, v in self.pairs.items() if k != owner})

    def test_w28_extent_and_original_pair_hash_cannot_be_replaced_by_descendant_hash(self):
        after = digest(take(self.w31, BUILDER, 212))
        for change, error in (({"bytes": 208}, "fixed extent mismatch"),
                              ({"sha256": after}, "checked PAIR digest mismatch")):
            with self.subTest(change=change):
                pairs = deepcopy(self.pairs)
                pairs[own.W28]["build"]["sections"][".setup_builder"].update(change)
                with self.assertRaisesRegex(own.VerificationError, error):
                    self.verify(pairs=pairs)

    def test_older_range_and_w30_complement_both_checked(self):
        pc, _ = self.pointers[LEGACY][".return_hook"]
        with self.assertRaisesRegex(own.VerificationError, "changed earlier section"):
            self.verify(w31=changed(self.w31, pc, b"\xff"))
        # Not in an enumerated W25-W29 range, even when no W30 list is supplied.
        with self.assertRaisesRegex(own.VerificationError, "outside the allowed edits"):
            self.verify(w31=changed(self.w31, 0x84003100, b"\xff"))
        with self.assertRaisesRegex(own.VerificationError, "after the allowed island"):
            self.verify(w31=changed(self.w31, ISLAND + 2048, b"\xff"))
        with self.assertRaisesRegex(own.VerificationError, "overlaps another earlier owned range"):
            self.verify(w30_sections={".reserved": [ISLAND + 8, 8]})

    def test_full_rx_progression_and_hook_reported_on_each_actual_image(self):
        report = self.verify()
        self.assertEqual(set(report["rx"]), {"w30", "w31", "shipping"})
        for role, row in report["rx"].items():
            with self.subTest(role=role):
                self.assertEqual(row["body_bytes"], 16)
                self.assertEqual(row["body_sha256"], digest(BODY))
                self.assertEqual(row["slice_sha256"], digest(BODY[2:12]))
                self.assertEqual([row[k] for k in ("entry", "first_fence", "owner_store", "second_fence")],
                                 [ENTRY, ENTRY + 2, ENTRY + 6, ENTRY + 8])
                self.assertEqual(row["return"], {"pc": ENTRY + 12, "bytes": 4, "target": HOOK + 4})
                self.assertEqual(row["hook"], {"pc": HOOK, "bytes": 4, "target": ENTRY, "link_register": 0})

    def test_rx_full_body_not_only_the_ordered_slice(self):
        for offset in (0, 15):
            with self.subTest(offset=offset):
                child = changed(self.w31, ENTRY + offset, b"\x00")
                self.assertEqual(take(child, ENTRY + 2, 10), BODY[2:12])
                with self.assertRaisesRegex(own.VerificationError, "w31 RX 16-byte body digest"):
                    self.verify(w31=child)

    def test_rx_sequence_requires_fences_store_and_return_even_in_redigested_fixture(self):
        for offset, data, label in ((2, "0f100000", "fence"), (6, "0100", "owner store"),
                                    (8, "13000000", "fence"), (12, "13000000", "return")):
            with self.subTest(offset=offset):
                image = changed(self.w31, ENTRY + offset, bytes.fromhex(data))
                body = take(image, ENTRY, 16)
                with patch.multiple(own, RX_BODY_SHA256=digest(body), RX_SLICE_SHA256=digest(body[2:12])):
                    with self.assertRaisesRegex(own.VerificationError, f"RX {label}"):
                        own._read_rx(image, "fixture")

    def test_rx_hook_target_checked_on_all_three_even_with_refreshed_image_pins(self):
        for role in ("w30", "w31", "shipping"):
            with self.subTest(role=role):
                images = dict(w30=self.w30, w31=self.w31, shipping=self.shipping)
                images[role] = changed(images[role], HOOK, bytes.fromhex("6f40e422"))
                ordering, production = deepcopy(self.ordering), deepcopy(self.production)
                w30_sha, shipping_sha = digest(images["w30"]), digest(images["shipping"])
                ordering["cohorts"]["child"]["code"] = w30_sha
                ordering["cohorts"]["selected"]["code"] = production["raw"]["CODE.bin"] = shipping_sha
                with patch.multiple(own, W30_SHA256=w30_sha, SHIPPING_SHA256=shipping_sha):
                    with self.assertRaisesRegex(own.VerificationError, f"{role} RX hook target/link"):
                        self.verify(ordering=ordering, production=production, **images)
        with self.assertRaisesRegex(own.VerificationError, "RX hooks differ across images"):
            self.verify(w31=changed(self.w31, HOOK, bytes.fromhex("ef40f422")))

    def test_shipping_is_pinned_independently_of_rx_or_experimental_diffs(self):
        with self.assertRaisesRegex(own.VerificationError, "shipping CODE pin mismatch"):
            self.verify(shipping=changed(self.shipping, BASE + 4, b"\x01"))

    def test_cli_reads_local_receipts_and_emits_json(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            here = root / "2026-12-05-npu-bootstrap-scalars"
            here.mkdir()
            for filename, data in (("ORDERING.json", self.ordering), ("PRODUCTION.json", self.production)):
                (here / filename).write_text(json.dumps(data), encoding="utf-8")
            for owner, receipt in self.pairs.items():
                path = root / owner
                path.mkdir()
                (path / "PAIR.json").write_text(json.dumps(receipt), encoding="utf-8")
            argv = ["--w30-here", str(here)]
            for option, data in (("parent", self.w30), ("child", self.w31), ("shipping", self.shipping)):
                path = root / f"{option}.bin"
                path.write_bytes(data)
                argv.extend([f"--{option}-code", str(path)])
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(own.main(argv), 0)
            self.assertEqual(json.loads(out.getvalue())["code_sha256"]["w31"], digest(self.w31))


if __name__ == "__main__":
    unittest.main()
