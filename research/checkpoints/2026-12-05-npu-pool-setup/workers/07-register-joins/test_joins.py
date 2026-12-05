"""Unit controls over synthetic snapshots; no live calls or firmware input."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

import joins


CUTS = {
    "stand": ("stand", 0, 1),
    "boot": ("cold", 1, 2),
    "small_ptr": ("cold", 4, 5),
    "small_clear": ("cold", 6, 7),
    "regular_ptr": ("cold", 9, 10),
    "finish": ("cold", 13, 14),
}
RAW = (0xC0321040, 0xE0582060, 0xF0903010)
SCRATCH = (0x35179951, 0x94F3CC00)


def bits(tag):
    return [0] + [((i * 0x91EA3805) ^ tag) & 0xFFFFFFFF for i in range(1, 32)]


def edit(gpr, changes):
    out = list(gpr)
    for i, value in changes.items():
        out[i] = value
    return out


def opaque_return(entry, tag, result):
    arbitrary = bits(tag)
    # Deliberately vary caller-saved lanes, including ra on the return PC.
    out = edit(entry, {i: arbitrary[i] for i in (1, 5, 6, 7, *range(10, 18), *range(28, 32))})
    out[10] = result
    return out


def snapshot_fixture(stand=None, caller=None, raw=RAW, scratch=SCRATCH):
    """Independent literals from s1-s3; never asks joins.py to build a result."""
    if stand is None:
        stand = edit(bits(0x57112D04), {1: 0x847BD0AA, 2: 0xD1002100, 3: 0xC4101000, 10: 0xF3A1BC77})
    if caller is None:
        caller = edit(bits(0x70691400), {1: 0x81234566, 2: 0xE2101000, 3: 0xA0123000,
                                         8: 0xE97531FD, 10: 0x87451234})
    saved = (caller[8], caller[1])

    def at(pc, gpr, slots=None):
        row = {"pc": pc, "gpr": list(gpr)}
        if slots is not None:
            row["frame"] = {"addr": caller[2] - 8, "le": struct.pack("<II", *slots).hex()}
        return row

    stood = edit(stand, {11: 28, 12: 29, 13: 19, 14: 20, 15: 0x3E901BC4})
    boot = edit(caller, {15: 28})
    framed = edit(boot, {2: caller[2] - 16, 10: 0x8A, 14: 0x3E901EB4, 15: 0x3E901EBE})
    get1 = edit(framed, {1: 0x84004ECA})
    small = opaque_return(get1, 0x647D1975, raw[0])
    clear = edit(small, {10: 0x12, 14: 0x4000, 15: 0x3E901EE0})
    get2 = edit(clear, {1: 0x84004EEE})
    regular = opaque_return(get2, 0x7ABC6340, raw[1])
    get3 = edit(regular, {1: 0x84004F2C, 8: 0x3E90469C, 10: 0x1D, 14: 0xB248E000, 15: 0xB248E000})
    last = opaque_return(get3, 0x1D32E578, raw[2])
    finish = edit(last, {1: caller[1], 8: caller[8], 15: 0x3E901F30})
    finished = edit(finish, {15: 0x3E901F38})
    ret = edit(finished, {2: caller[2], 10: 0})
    return {
        "stand": [at(0x84004CCC, stand), at(0x84004D0C, stood)],
        "cold": [at(0x84004E76, caller), at(0x84004E78, boot, scratch),
                 at(0x84004EC6, framed, (scratch[0], caller[1])), at(0x84005200, get1, saved),
                 at(0x84004ECA, small, saved), at(0x84004ECE, small, saved),
                 at(0x84004EE4, clear, saved), at(0x84004EEC, clear, saved), at(0x84005200, get2, saved),
                 at(0x84004EEE, regular, saved), at(0x84004EF2, regular, saved),
                 at(0x84005200, get3, saved), at(0x84004F2C, last, saved),
                 at(0x84004F34, finish, saved), at(0x84004F44, finished, saved), at(0x84004F48, ret)],
    }


def slot_words(row):
    return struct.unpack("<II", bytes.fromhex(row["frame"]["le"])) if "frame" in row else None


class JoinsTests(unittest.TestCase):
    def test_all_slices_and_ordered_data_effects(self):
        doc = snapshot_fixture()
        self.assertEqual(joins.check_trace(doc)["strict_gpr_joins"], list(CUTS))
        desc = ((0x3E901B9C, 4, 28), (0x3E901BA0, 4, 0), (0x3E901BA8, 4, 29), (0x3E901BAC, 4, 0),
                (0x3E901BB8, 4, 19), (0x3E901BBC, 4, 0), (0x3E901BC4, 4, 20), (0x3E901BC8, 4, 0))
        want = {"stand": desc, "boot": desc, "small_ptr": ((0xA01237E0, 4, RAW[0]),),
                "small_clear": ((0x3E901BA4, 2, 0), (0xA01237D8, 2, 0)),
                "regular_ptr": ((0xA01237DC, 4, RAW[1]),),
                "finish": ((0x3E901BC0, 4, RAW[2]), (0x3E901BB4, 2, 0), (0xA01237EC, 2, 0))}
        for name, (part, i, j) in CUTS.items():
            with self.subTest(join=name):
                before, after = doc[part][i], doc[part][j]
                self.assertEqual(joins.native_effect(name, before["gpr"], slot_words(before)),
                                 (tuple(after["gpr"]), slot_words(after), want[name]))
        site = doc["cold"][4]
        effect = joins.native_effect("small_ptr", edit(site["gpr"], {3: 0xFFFFFFF0}), slot_words(site))
        self.assertEqual(effect[2], ((0x7D0, 4, RAW[0]),))

    def test_independently_vary_each_input_lane_at_each_slice(self):
        doc = snapshot_fixture()
        fixed_at_site = {"boot": {15}, "small_clear": {10, 15}, "finish": {15}}
        overwritten = {"stand": set(range(11, 16)), "boot": {10, 14, 15}, "finish": {15}}
        for name, (part, i, j) in CUTS.items():
            before, after = doc[part][i], doc[part][j]
            for lane in range(1, 32):
                if lane in fixed_at_site.get(name, ()):
                    continue
                with self.subTest(join=name, lane=lane):
                    new_value = before["gpr"][lane] ^ (0x40 if lane == 2 else 0x80000000)
                    input_gpr = edit(before["gpr"], {lane: new_value})
                    expected, slots = list(after["gpr"]), slot_words(after)
                    if lane not in overwritten.get(name, ()):
                        expected[lane] = new_value - 16 if (name, lane) == ("boot", 2) else new_value
                    if (name, lane) == ("boot", 1):
                        slots = (slots[0], new_value)
                    got = joins.native_effect(name, input_gpr, slot_words(before))
                    self.assertEqual(got[:2], (tuple(expected), slots))

    def test_independent_caller_and_result_controls_in_whole_trace(self):
        doc = snapshot_fixture()
        for keyword, stream in (("stand", "stand"), ("caller", "cold")):
            original = doc[stream][0]["gpr"]
            for lane in range(1, 32):
                with self.subTest(stream=stream, lane=lane):
                    alternate = edit(original, {lane: original[lane] ^ (0x40 if lane == 2 else 0x80000000)})
                    joins.check_trace(snapshot_fixture(**{keyword: alternate}))
        for i in range(3):
            with self.subTest(result=i):
                alternate = list(RAW)
                alternate[i] ^= 0x80000000
                joins.check_trace(snapshot_fixture(raw=alternate))

    def test_every_join_rejects_each_individual_gpr_corruption(self):
        for name, (part, _, j) in CUTS.items():
            for lane in range(32):
                with self.subTest(join=name, lane=lane):
                    doc = snapshot_fixture()
                    doc[part][j]["gpr"][lane] ^= (0x10 if lane == 2 else 1)
                    with self.assertRaisesRegex(joins.ContractError, rf"{name}\.join:.*x{lane}/"):
                        joins.check_trace(doc)

    def test_frame_split_and_slot_integrity(self):
        for j, lane, wrong, label in (
            (2, 0, 0xE97531FD, "boot.join"),       # s0 saved one instruction too soon
            (2, 1, 0x84004ECA, "boot.join"),       # getter link is not the caller's ra
            (3, 0, SCRATCH[0], "getter_small"),    # native c.swsp s0 not reflected
            (3, 1, 0x84004ECA, "getter_small"),
            (5, 1, SCRATCH[1], "small_ptr.join"),
            (14, 0, SCRATCH[0], "finish.join"),
        ):
            with self.subTest(label=label, slot=lane):
                doc = snapshot_fixture()
                row = doc["cold"][j]
                words = list(slot_words(row))
                words[lane] = wrong
                row["frame"]["le"] = struct.pack("<II", *words).hex()
                with self.assertRaisesRegex(joins.ContractError, rf"{label}: native slots"):
                    joins.check_trace(doc)
        doc = snapshot_fixture()
        doc["cold"][3]["frame"]["addr"] += 4
        with self.assertRaisesRegex(joins.ContractError, r"getter_small: frame bytes must start"):
            joins.check_trace(doc)

    def test_getter_arguments_link_and_frame_are_not_just_join_labels(self):
        for j, label, lanes in ((3, "getter_small", (1, 2, 3, 8, 10, 28)),
                                (8, "getter_regular", (1, 10)), (11, "getter_finish", (1, 8, 10))):
            for lane in lanes:
                with self.subTest(label=label, lane=lane):
                    doc = snapshot_fixture()
                    doc["cold"][j]["gpr"][lane] ^= (0x10 if lane == 2 else 1)
                    with self.assertRaisesRegex(joins.ContractError, rf"{label}.*x{lane}/"):
                        joins.check_trace(doc)

    def test_consistent_but_wrong_inputs_at_native_boundaries(self):
        doc = snapshot_fixture()
        doc["cold"][1]["gpr"][10] ^= 1  # boot overwrites a0, but its site must still see original a0
        with self.assertRaisesRegex(joins.ContractError, r"boot\.site:.*a0"):
            joins.check_trace(doc)
        for i, j, lane, label in ((6, 7, 15, "small_clear"), (13, 14, 1, "finish"), (13, 14, 10, "finish")):
            with self.subTest(label=label, lane=lane):
                doc = snapshot_fixture()
                for row in (doc["cold"][i], doc["cold"][j]):
                    row["gpr"][lane] ^= 0x80000000
                with self.assertRaisesRegex(joins.ContractError, rf"{label}\.site:.*x{lane}/"):
                    joins.check_trace(doc)

    def test_public_abi_can_pass_when_strict_join_fails(self):
        doc = snapshot_fixture()
        entry, ret = (row["gpr"] for row in doc["stand"])
        ret[10] ^= 1  # void a0 is unspecified publicly, but W28 preserves it
        ret[31] ^= 1  # t6 is caller-saved
        self.assertEqual(joins.pre_ret_abi_diffs("stand", entry, ret), ())
        with self.assertRaisesRegex(joins.ContractError, r"stand\.join:.*a0.*t6"):
            joins.check_trace(doc)
        self.assertIn("x3/gp", joins.pre_ret_abi_diffs("stand", entry, edit(ret, {3: 0}))[0])
        cold_entry, cold_ret = doc["cold"][0]["gpr"], doc["cold"][-1]["gpr"]
        self.assertIn("x10/a0", joins.pre_ret_abi_diffs("cold", cold_entry, edit(cold_ret, {10: 1}))[0])

    def test_paired_parent_compares_registers_not_initial_scratch(self):
        original = snapshot_fixture()
        candidate = snapshot_fixture(scratch=(0x12345678, 0xABCDEF13))
        self.assertTrue(joins.check_trace(candidate, original)["paired_parent"])
        caller = original["cold"][0]["gpr"]
        candidate = snapshot_fixture(caller=edit(caller, {15: caller[15] ^ 1}))
        self.assertFalse(joins.check_trace(candidate)["paired_parent"])
        with self.assertRaisesRegex(joins.ContractError, r"parent vs candidate entry:.*a5"):
            joins.check_trace(candidate, original)

    def test_input_rejects_missing_misordered_or_non_u32_observations(self):
        doc = snapshot_fixture()
        doc["cold"].pop()
        with self.assertRaisesRegex(joins.ContractError, "ordered snapshots"):
            joins.check_trace(doc)
        doc = snapshot_fixture()
        doc["cold"][3], doc["cold"][8] = doc["cold"][8], doc["cold"][3]  # same getter PC, different call
        with self.assertRaisesRegex(joins.ContractError, "getter_small"):
            joins.check_trace(doc)
        for value in (True, -1, 0x100000000):
            doc = snapshot_fixture()
            doc["stand"][0]["gpr"][10] = value
            with self.assertRaisesRegex(joins.ContractError, "unsigned RV32 GPRs"):
                joins.check_trace(doc)

    def test_local_json_entry_point(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "synthetic.json"
            path.write_text(json.dumps(snapshot_fixture()), encoding="utf-8")
            out = StringIO()
            with redirect_stdout(out):
                self.assertEqual(joins.main([str(path)]), 0)
            self.assertEqual(json.loads(out.getvalue())["strict_gpr_joins"], list(CUTS))
            for text, message in (('{"stand":[],"stand":[]}', "duplicate JSON field"),
                                  (" " * (64 * 1024 + 1), "exceeds 64 KiB")):
                path.write_text(text, encoding="utf-8")
                err = StringIO()
                with redirect_stderr(err):
                    self.assertEqual(joins.main([str(path)]), 1)
                self.assertIn(message, err.getvalue())


if __name__ == "__main__":
    unittest.main()
