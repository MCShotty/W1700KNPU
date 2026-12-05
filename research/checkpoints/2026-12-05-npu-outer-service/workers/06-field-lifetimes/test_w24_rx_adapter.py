"""Stdlib projection tests; opt-in end-to-end replay of the recorded W24 scenes."""
from copy import deepcopy
import json
import os
import unittest

from rx_history import HistoryError, NO_ID, READY, REARM, U32
from rx_history_io import SCHEMA, actual_inputs, check_inputs, parse_fixture
from w24_rx_adapter import FixtureLayout, project


def effects(history, role, op, field):
    return [(i, e) for i, e in enumerate(history)
            if (e["role"], e["op"], e["field"]) == (role, op, field)]


def toy_inputs(origin, refused=False):
    """Unit-test coordinates only; never supplied to actual_inputs or outer_run."""
    word = origin + 0x20000
    layout = FixtureLayout((origin, origin + 0x10000), (word, word + 4),
                           (word + 8, word + 12), (word + 16, word + 20),
                           (word + 24, word + 28), word + 32,
                           (word + 36, word + 40), origin + 0x40000)
    slot = layout.rx_bases[1] + 1023 * 32
    old, new = 5 << 11, 19 << 11
    status = READY | 0x21
    plan = {"id": 19, "forward": {"band": 1, "result": 23, "reads": [
        {"offset": 4, "width": 4}, {"offset": 1, "width": 1}, {"offset": 12, "width": 2}]}}
    case = dict(ring=1, start=1023, budget=1,
                slots=[dict(status=status, data_offset=old, metadata=bytes(range(16)).hex())],
                stats=dict(ready=7, no_id=2, no_id_total=3),
                pops=[{"id": NO_ID} if refused else plan],
                band_cursors=[9, 3], band_widths=[None, None if refused else 2])
    keys = [("outer-entry", 1, 1), ("r", word + 4, 4, 1023), ("r", slot + 4, 4, status),
            ("r", word + 20, 4, 7), ("w", word + 20, 4, 8),
            ("r", slot + 8, 4, layout.pool_origin + old), ("call", "pop"),
            ("return", "pop", NO_ID if refused else 19)]
    if refused:
        keys += [("r", word + 32, 4, 3), ("r", word + 28, 4, 2), ("w", word + 28, 4, 3),
                 ("w", word + 32, 4, 4), ("w", slot + 4, 4, REARM), ("w", word + 12, 4, 1023)]
    else:
        keys += [("w", slot + 8, 4, layout.pool_origin + new), ("w", slot + 4, 4, REARM),
                 ("call", "forward", layout.pool_origin + old, 0x21, 5, slot + 16, "band_out", 0),
                 ("r", slot + 20, 4, 0x07060504), ("r", slot + 17, 1, 1),
                 ("r", slot + 28, 2, 0x0d0c), ("w", "band_out", 1, 1),
                 ("return", "forward", 23, 1), ("w", word + 12, 4, 1023),
                 ("call", "publish", 1, 1), ("w", word + 40, 2, 4), ("return", "publish", 0)]
    keys += [("w", word + 4, 4, 0), ("outer-return", 1)]
    return case, layout, [(key, origin) for key in keys]


class ProjectionTests(unittest.TestCase):
    def test_descriptor_projection_and_differential_survive_relocated_coordinates(self):
        for refused in (False, True):
            with self.subTest(refused=refused):
                case, layout, raw = toy_inputs(1024, refused)
                _, relocated, raw_relocated = toy_inputs(4096, refused)
                left, right = project(raw, layout), project(raw_relocated, relocated)
                row = dict(fixture=case, reference=left, candidate=right)
                bundle = dict(schema=SCHEMA, cases={"toy": row})
                self.assertEqual(check_inputs(json.loads(json.dumps(bundle))), {"toy": len(left)})

                desc = "rx[1].slot[1023]"
                (rearm, status), = effects(right, "outer", "w", desc + ".status")
                self.assertEqual((status["width"], status["value"]), (4, REARM))
                if refused:
                    self.assertFalse(effects(right, "outer", "w", desc + ".data_address"))
                    (_, before), = effects(right, "outer", "r", desc + ".data_address")
                    wrong = {**before, "op": "w"}  # even this same-value store must fail
                    row["candidate"] = right[:rearm] + [wrong] + right[rearm:]
                else:
                    (replace, store), = effects(right, "outer", "w", desc + ".data_address")
                    self.assertEqual((store["width"], store["value"]), (4, 19 << 11))
                    self.assertLess(replace, rearm)
                    wrong = list(right)
                    wrong[replace], wrong[rearm] = wrong[rearm], wrong[replace]
                    row["candidate"] = wrong
                with self.assertRaisesRegex(HistoryError, r"candidate: event\["):
                    check_inputs(bundle)

    def test_raw_partial_address_store_is_not_normalized_as_a_word(self):
        _, layout, raw = toy_inputs(1024)
        slot = layout.rx_bases[1] + 1023 * 32
        i = next(i for i, (key, _) in enumerate(raw) if key[:2] == ("w", slot + 8))
        raw[i] = (("w", slot + 9, 1, 0), None)
        with self.assertRaisesRegex(HistoryError, r"data_address: expected a whole 4-byte word"):
            project(raw, layout)

    def test_metadata_reads_need_an_explicit_in_object_schedule(self):
        case, _, _ = toy_inputs(1024)
        for reads in ([], [{"offset": 16, "width": 1}], [{"offset": 14, "width": 4}],
                      [{"offset": 0, "width": 8}]):
            with self.subTest(reads=reads):
                invalid = deepcopy(case)
                invalid["pops"][0]["forward"]["reads"] = reads
                with self.assertRaisesRegex(HistoryError, r"case\.pops\[0\]\.forward\.reads.*metadata read"):
                    parse_fixture(invalid)


@unittest.skipUnless(os.environ.get("W24_RX_REPLAY") == "1", "optional: set W24_RX_REPLAY=1 for local CPU views")
class RecordedReplayTests(unittest.TestCase):
    def test_real_public_entry_traces_have_expected_descriptor_and_publication_order(self):
        bundle = actual_inputs(os.environ.get("W24_RX_CACHE") or None)
        self.assertEqual(json.loads(json.dumps(bundle)), bundle)
        self.assertEqual(set(check_inputs(bundle)), {"ready", "refused", "empty"})
        for label, ring, start, accepted, refused, last, band_index, raw_count in (
                ("ready", 0, 1021, 8, 0, 4, 33, 435), ("refused", 1, 1020, 7, 1, 3, 2, 407)):
            row = bundle["cases"][label]
            case, receipt = row["fixture"], row["receipt"]
            self.assertEqual((case["ring"], case["start"]), (ring, start))
            self.assertEqual((receipt["accepted"], receipt["refused"], receipt["event_count"]),
                             (accepted, refused, raw_count))
            for side in ("reference", "candidate"):
                with self.subTest(scene=label, side=side):
                    self.assert_records(case, row[side], accepted, refused, last, band_index)
        row = bundle["cases"]["empty"]
        self.assertEqual(row["receipt"]["event_count"], 7)
        empty = row["fixture"]["slots"][0]["status"]
        self.assertFalse(empty & READY)
        for side in ("reference", "candidate"):
            self.assertEqual([(e["role"], e["op"], e["field"], e.get("width"), e.get("value"))
                              for e in row[side]], [
                ("outer", "enter", "rx[0]", None, 0),
                ("outer", "r", "rx[0].software_cursor", 4, 0),
                ("outer", "r", "rx[0].slot[0].status", 4, empty),
                ("outer", "w", "rx[0].software_cursor", 4, 0),
                ("outer", "return", "rx[0]", None, 0),
            ])

    def assert_records(self, case, history, accepted, refused, last, band_index):
        rx = f"rx[{case['ring']}]"
        root = f"rx[{1 - case['ring']}]"
        self.assertFalse(any(e["field"].startswith(root) for e in history))
        attempts = accepted + refused
        (public, index), = effects(history, "outer", "w", rx + ".public_index")
        (call, publication), = effects(history, "publish", "call", "band[0].publish")
        (band_public, port), = effects(history, "publish", "w", "band[0].public_index")
        (save, cursor), = effects(history, "outer", "w", rx + ".software_cursor")
        self.assertTrue(public < call < band_public < save == len(history) - 2)
        self.assertEqual((index["width"], index["value"], publication["value"], port["value"],
                          cursor["width"], cursor["value"]), (4, last, accepted, band_index, 4, last + 1))
        self.assertIn(port["width"], (2, 4))
        for name in (rx + ".stats.no_id", "rx.stats.no_id_total"):
            writes = effects(history, "outer", "w", name)
            self.assertEqual(len(writes), refused)
            if refused:
                key = "no_id_total" if name.endswith("no_id_total") else "no_id"
                self.assertEqual((writes[0][1]["width"], writes[0][1]["value"]),
                                 (4, (case["stats"][key] + 1) & U32))
        stats = effects(history, "outer", "w", rx + ".stats.ready")
        replies = effects(history, "pop", "return", "pool.id")
        self.assertEqual(len(stats), attempts)
        self.assertEqual(len(replies), attempts)
        for j, slot in enumerate(case["slots"][:attempts]):
            desc = f"{rx}.slot[{(case['start'] + j) % 1024}]"
            (probe, status), = effects(history, "outer", "r", desc + ".status")
            (rearm, armed), = effects(history, "outer", "w", desc + ".status")
            (buffer_read, old), = effects(history, "outer", "r", desc + ".data_address")
            stat_i, stat = stats[j]
            reply_i, pop = replies[j]
            self.assertTrue(probe < stat_i < buffer_read < reply_i < rearm < public)
            self.assertEqual((status["width"], status["value"]), (4, slot["status"]))
            self.assertTrue(status["value"] & READY)
            self.assertEqual((stat["width"], stat["value"]), (4, (case["stats"]["ready"] + j + 1) & U32))
            self.assertEqual((old["width"], old["value"]), (4, slot["data_offset"]))
            self.assertEqual((armed["width"], armed["value"]), (4, REARM))
            stores = effects(history, "outer", "w", desc + ".data_address")
            forwards = effects(history, "forward", "call", desc + ".metadata")
            if j == accepted:
                self.assertEqual(pop["value"], NO_ID)
                self.assertFalse(stores or forwards)
                continue
            (replace, new), = stores
            (forward, args), = forwards
            (leave, _), = effects(history, "forward", "return", desc + ".metadata")
            self.assertTrue(reply_i < replace < rearm < forward < leave < public)
            self.assertEqual((new["width"], new["value"]), (4, pop["value"] << 11))
            self.assertNotEqual(new["value"], old["value"])
            self.assertEqual(args["value"]["data_offset"], old["value"])
            self.assertEqual(args["value"]["length"], slot["status"] & 0xffff)
            reads = [e for e in history[forward + 1:leave] if e["role"] == "forward" and e["op"] == "r"]
            self.assertTrue(reads)
            data = bytes.fromhex(slot["metadata"])
            for read in reads:
                name, offset = read["field"].rsplit("+", 1)
                offset, width = int(offset, 16), read["width"]
                self.assertEqual(name, desc + ".metadata")
                self.assertTrue(width in (1, 2, 4) and offset + width <= len(data))
                self.assertEqual(read["value"], int.from_bytes(data[offset:offset + width], "little"))


if __name__ == "__main__":
    unittest.main()
