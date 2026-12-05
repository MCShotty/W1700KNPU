"""Synthetic receipt assertions only; no capture, execution or receipt export."""
import unittest

from secondary_prefix import Invalid, verify

BASE, GP, STATS = 0x100000, 0x200000, 0x300000
RAW, CALLER = 53, 0x84001234
STATUS, RELEASE = 0x100, 0x200  # Distinct synthetic site identifiers, not bindings.


def le(value, size):
    return value.to_bytes(size, "little")


def example(*, path="native", stats=True, wrap=False, cut="complete"):
    producer, next_producer = (16383, 0) if wrap else (8, 9)
    total_before, total_after = (0xFFFFFFFF, 0) if wrap else (29, 30)
    stat_before, stat_after = (0xFFFFFFFF, 0) if wrap else (0, 1)
    hold, resident = producer - 2, producer - 1
    cells = bytearray(32768)
    for slot, token in ((0, RAW), (hold, 13), (resident, 14), (producer, 72)):
        cells[2*slot:2*slot + 2] = le(token, 2)
    initial = b"\x5a\xa5" + cells + b"\x38\x93"
    i = 2 + 2*producer
    written = initial[:i] + le(RAW, 2) + initial[i+2:]
    sites = {"status": STATUS, "release": RELEASE}
    table_pc, total_pc, load_pc, stat_pc = 0x84004D44, 0x84004D4C, 0x84004D54, 0x84004D58
    if path == "w27":
        table_pc, total_pc, load_pc, stat_pc = 0x84059820, 0x84059824, 0x84059828, 0x8405982A
        sites.update(table=table_pc, total=total_pc)
        if stats:
            sites.update(stat_read=load_pc, stat=stat_pc)

    rows = [
        ("entry", ["entry", 0x84004D0E, RAW, CALLER]),
        ("call", ["acquire-call", 0x84004D1E, 0x840064B4]),
        ("status", ["status-read", STATUS]),
        ("acquired", ["acquired", 0x84004D22, 0]),
        ("table", ["store", table_pc, BASE + 2*producer, 2, RAW]),
        ("total", ["store", total_pc, GP + 0x7E4, 4, total_after]),
    ]
    if stats:
        rows += [("load", ["load", load_pc, STATS + 0x18, 4, stat_before]),
                 ("stat", ["store", stat_pc, STATS + 0x18, 4, stat_after])]
    rows += [
        ("prewrap", ["prewrap", 0x84004D5A, producer + 1]),
        ("cursor", ["store", 0x84004D6E, GP + 0x7D8, 2, next_producer]),
        ("tail", ["release-tail", 0x84004D7C, 0x8400651C]),
        ("release", ["release-store", RELEASE]),
        ("caller", ["return", CALLER]),
    ]
    stop = len(rows) if cut == "complete" else [name for name, _ in rows].index(cut)
    end = ["complete"] if cut == "complete" else ["before", cut, rows[stop][1][1]]
    seen = {name for name, _ in rows[:stop]}

    def word(addr, before, width, after=None):
        return addr, le(before, width), le(before if after is None else after, width)

    images = {
        "table": (BASE - 2, initial, written),
        "table_ptr": word(GP + 0x7E0, BASE, 4),
        "cursor": word(GP + 0x7D8, producer, 2, next_producer),
        "total": word(GP + 0x7E4, total_before, 4, total_after),
        "stats_ptr": word(0x3E901F08, STATS if stats else 0, 4),
        "regular": word(0x400000, 29, 4),
        "consumer": word(0x500000, 71, 2),
    }
    if stats:
        images["stat"] = word(STATS + 0x18, stat_before, 4, stat_after)
    ram = {name: [addr, old.hex(), (new if name in seen else old).hex()]
           for name, (addr, old, new) in images.items()}
    return dict(schema="w27-secondary-return-v1", capture="synthetic test", path=path, gp=GP,
                held=RAW, resident=[resident], held_back=hold, ram=ram, sites=sites,
                events=[event for _, event in rows[:stop]], end=end)


class TestSecondaryPrefix(unittest.TestCase):
    def test_all_cuts_and_completed_histories(self):
        for path in ("native", "w27"):
            for stats in (False, True):
                for wrap in (False, True):
                    order = ["table", "total"] + (["stat"] if stats else []) + ["cursor", "release"]
                    retired = []
                    for cut in ["status", *order, "caller", "complete"]:
                        with self.subTest(path=path, stats=stats, wrap=wrap, cut=cut):
                            result = verify(example(path=path, stats=stats, wrap=wrap, cut=cut))
                            complete = cut == "complete"
                            self.assertEqual(result["kind"], "complete" if complete else "prefix")
                            self.assertEqual(result["before"], None if complete else cut)
                            self.assertIs(result["returned"], True if complete else None)
                            self.assertEqual(result["status_reads"], int(cut != "status"))
                            self.assertEqual(result["acquire_return_observed"], cut != "status")
                            self.assertEqual(result["writes"], retired)
                            self.assertEqual(result["release_store_observed"], "release" in retired)
                            self.assertEqual(result["stats_present"], stats)
                            self.assertEqual(result["wrapped"], wrap and "cursor" in retired)
                            old, new = (16383, 0) if wrap else (8, 9)
                            self.assertEqual(result["producer_before"], old)
                            self.assertEqual(result["producer_at_end"], new if "cursor" in retired else old)
                        if cut in order:
                            retired.append(cut)

    def test_boundaries_cannot_credit_unobserved_effects(self):
        pending = example(cut="status")
        pending["events"].append(["status-read", STATUS])
        with self.assertRaises(Invalid):
            verify(pending)
        pending = example(cut="status")
        pending["end"] = ["before", "status", RELEASE]
        with self.assertRaises(Invalid):
            verify(pending)
        pending["end"] = ["failed"]  # Malformed outcome label, not a lock run.
        with self.assertRaises(Invalid):
            verify(pending)
        tail_only = example(cut="release")
        tail_only["end"] = ["before", "caller", CALLER]
        with self.assertRaises(Invalid):
            verify(tail_only)
        caller = example(cut="caller")
        caller["end"] = ["complete"]
        with self.assertRaises(Invalid):
            verify(caller)

    def test_exact_order_and_multiplicity(self):
        # Identical end images do not excuse reordered or repeated events.
        for a, b in ((4, 5), (7, 9), (2, 11)):  # table/total, stat/cursor, status/release
            r = example()
            r["events"][a], r["events"][b] = r["events"][b], r["events"][a]
            with self.assertRaises(Invalid):
                verify(r)
        r = example()
        r["events"].insert(5, r["events"][4])
        with self.assertRaises(Invalid):
            verify(r)
        r = example(stats=False)
        r["events"].insert(6, ["load", 0x84004D54, STATS + 0x18, 4, 0])
        with self.assertRaises(Invalid):
            verify(r)
        r = example(stats=False, cut="cursor")
        r["end"] = ["before", "stat", 0x84004D58]
        with self.assertRaises(Invalid):
            verify(r)

    def test_effect_payloads_and_real_wrap(self):
        for index, field, value in ((4, 2, BASE + 32768), (4, 3, 4), (5, 4, 1),
                                    (7, 2, STATS + 0x4C), (8, 2, 0), (9, 4, 1),
                                    (12, 1, CALLER + 2)):
            with self.subTest(index=index, field=field):
                r = example(wrap=True)
                r["events"][index][field] = value
                with self.assertRaises(Invalid):
                    verify(r)
        r = example(cut="status")
        r["ram"]["cursor"][1:] = [le(16384, 2).hex()] * 2
        with self.assertRaises(Invalid):
            verify(r)

    def test_whole_ranges_must_match(self):
        for name, offset in (("table", 0), ("table", -1), ("table", 2), ("table_ptr", 0),
                             ("stats_ptr", 0), ("regular", 0), ("consumer", 0)):
            with self.subTest(name=name, offset=offset):
                r = example()
                image = bytearray.fromhex(r["ram"][name][2])
                image[offset] ^= 1
                r["ram"][name][2] = image.hex()
                with self.assertRaises(Invalid):
                    verify(r)
        r = example()
        r["ram"]["regular"][0] = BASE
        with self.assertRaises(Invalid):
            verify(r)

    def test_guarded_allocation_ownership_and_room(self):
        r = example(cut="status")
        r["ram"]["table"][1:] = [img[:72] for img in r["ram"]["table"][1:]]
        with self.assertRaisesRegex(Invalid, "16384"):
            verify(r)
        r = example()
        r["events"][0][2] += 0x10000
        with self.assertRaisesRegex(Invalid, "raw return ID"):
            verify(r)
        r = example()
        r["held"] += 1
        with self.assertRaisesRegex(Invalid, "not CPU-held"):
            verify(r)
        r = example()
        r["resident"].append(8)
        with self.assertRaisesRegex(Invalid, "free producer slot"):
            verify(r)
        r = example()
        i = 4 + 4*r["held_back"]  # Hex offset of the held-back table cell.
        r["ram"]["table"][1:] = [img[:i] + le(RAW, 2).hex() + img[i+4:]
                                  for img in r["ram"]["table"][1:]]
        with self.assertRaisesRegex(Invalid, "duplicates a resident"):
            verify(r)


if __name__ == "__main__":
    unittest.main()
