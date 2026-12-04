"""Synthetic observations, constructed without the verifier's grammar or constants."""

import unittest

from rx_9fc8_ledger import LedgerError, verify


ARENA = 0x3E890000
POOL = 0x81234000


def add(rows, kind, **data):
    rows.append(dict(seq=len(rows), kind=kind, **data))


def skb_at(ordinal):
    return 0x200 + (ordinal ^ 0x155)


def native_trace(refusals=(), *, ids=None, pools=None):
    refused, ids, pools = set(refusals), ids or {}, pools or {}
    rows = []

    def read(pc, addr, value):
        add(rows, "read", pc=pc, addr=addr, width=4, value=value)

    def write(pc, addr, value):
        add(rows, "write", pc=pc, addr=addr, width=4, value=value)

    add(rows, "entry", pc=0x84009FC8)
    read(0x84009FCC, 0x1FB54710, 0x222)
    write(0x84009FF2, 0x1FB54710, 0x80000222)
    add(rows, "call", pc=0x84009FFA, target=0x84005200, a0=0x182)
    add(rows, "helper_return", pc=0x84009FFE, target=0x84005200, a0=ARENA)
    write(0x8400A00E, 0x1FB50900, 0x1E890000)
    read(0x8400A012, 0x1FB50904, 0xDEADBEEF)
    write(0x8400A022, 0x1FB50904, 0xDEADA400)
    write(0x8400A028, 0x1FB50910, 0x1E898000)
    read(0x8400A02C, 0x1FB50914, 0x1234FFFF)
    write(0x8400A040, 0x1FB50914, 0x1234E400)
    read(0x8400A044, 0x3E902AB8, 0)
    for sample in (0, POOL):
        add(rows, "call", pc=0x8400A04E, target=0x8400420A, a0=100)
        read(0x8400A052, 0x3E902AB8, sample)

    fails, successes = 0xFFFFFFFE, 0xFFFFFFFF  # include nonzero seeds and wrap
    for bank in range(2):
        base, anchor = ARENA + bank * 32768, 0x3E901F28 + bank * 4
        write(0x8400A07E, anchor, base)
        for slot in range(1024):
            ordinal = bank * 1024 + slot
            desc = base + slot * 32
            if slot != 0:
                read(0x8400A0D6, anchor, base)
            raw = 0xFFFFFFFF if ordinal in refused else ids.get(ordinal, skb_at(ordinal))
            add(rows, "call", pc=0x8400A0E0, target=0x84004C16)
            add(rows, "helper_return", pc=0x8400A0E4, target=0x84004C16, a0=raw)
            if ordinal in refused:
                read(0x8400A0EC, 0x3E9046D4, fails)
                fails = (fails + 1) % 2**32
                write(0x8400A0FC, 0x3E9046D4, fails)
                add(rows, "log", pc=0x8400A100, target=0x840048F4,
                    format="skbufid=%d index=%d maclloc failed\n", a1=-1 % 2**32, a2=slot)
            else:
                pool = pools.get(ordinal, POOL)
                dirty = 0xFEDA1000 ^ (ordinal << 16) ^ ordinal
                read(0x8400A098, 0x3E902AB8, pool)
                read(0x8400A09C, desc + 4, dirty)
                read(0x8400A0A0, 0x3E9046DC, successes)
                packet_word = 2**31 + (pool + 2048 * raw) % 2**30
                write(0x8400A0BC, desc + 8, packet_word)
                successes = (successes + 1) % 2**32
                write(0x8400A0C4, 0x3E9046DC, successes)
                write(0x8400A0C8, desc + 4, dirty % 2**31 // 2**16 * 2**16 + 2048)
        write(0x8400A112, 0x1FB50908 + bank * 16, 1023)
        write(0x8400A11A, 0x1FB5090C + bank * 16, 0)
    read(0x8400A12E, 0x1FB50A04, 0xAAAA0001)
    write(0x8400A13A, 0x1FB50A04, 0xAAAA0005)
    add(rows, "return", pc=0x8400A158, a0=0)
    return rows


def site(rows, kind, pc, visit=0):
    return [i for i, row in enumerate(rows) if row["kind"] == kind and row.get("pc") == pc][visit]


def seal(native, *, cut=None, installed=False, done=True, dispositions=()):
    rows = [row.copy() for row in native[:cut]]
    add(rows, "stop", next_pc=None if cut is None else native[cut]["pc"])
    for record in dispositions:
        add(rows, "model_dispose", **record)
    add(rows, "end", native_complete=cut is None, all_slots_installed=installed,
        unpublished_disposition_complete=done)
    return rows


def disposition(native, ordinal, *, known=True):
    seq = site(native, "helper_return", 0x8400A0E4, ordinal)
    raw = native[seq]["a0"]
    word = 2**31 + (native[seq + 1]["value"] + raw * 2048) % 2**30 if known else None
    return dict(ordinal=ordinal, helper_return_seq=seq, skb_id=raw, packet_word=word)


class CreditLedgerTests(unittest.TestCase):
    def test_normal_allocation_and_exact_order(self):
        changed_pool = 0x83234000
        native = native_trace(pools={17: changed_pool})
        report = verify(seal(native, installed=True))
        self.assertEqual(report["path"], "normal-allocation")
        self.assertEqual(report["claims"], dict(native_complete=True, all_slots_installed=True,
                                                unpublished_disposition_complete=True))
        self.assertEqual(report["counts"], dict(pending=0, disposed=0, retained=2048))
        self.assertEqual(report["refusals"], [])
        for credit in report["credits"]:
            with self.subTest(ordinal=credit["ordinal"]):
                bank = report["banks"][credit["bank"]]
                order = [credit[k] for k in ("helper_return_seq", "pointer_write_seq",
                                              "success_count_seq", "control_write_seq")]
                order.extend((bank["count_write_seq"], bank["index_write_seq"],
                              report["enable_write_seq"], report["native_return_seq"]))
                self.assertEqual(order, sorted(set(order)))
                self.assertEqual(credit["publication"], "paired")
        self.assertLess(report["banks"][0]["index_write_seq"], site(native, "call", 0x8400A0E0, 1024))
        self.assertEqual(report["credits"][1024]["descriptor"], ARENA + 32768)
        self.assertEqual(report["credits"][17]["pool_base"], changed_pool)
        self.assertEqual(report["credits"][17]["packet_word"], 2**31 + (changed_pool + skb_at(17)*2048) % 2**30)

    def test_first_interior_last_controlled_refusal_still_returns_zero(self):
        for ordinal, name in ((0, "first"), (1026, "interior"), (2047, "last")):
            with self.subTest(ordinal=ordinal):
                native = native_trace((ordinal,))
                report = verify(seal(native), expected_refusals=(ordinal,))
                self.assertEqual(report["path"], "controlled-refusal")
                self.assertTrue(report["claims"]["native_complete"])
                self.assertFalse(report["claims"]["all_slots_installed"])
                self.assertEqual(report["counts"], dict(pending=0, disposed=0, retained=2047))
                self.assertEqual(native[report["native_return_seq"]]["a0"], 0)
                refused, = report["refusals"]
                self.assertEqual((refused["ordinal"], refused["position"]), (ordinal, name))
                self.assertEqual(refused["skb_id"], 0xFFFFFFFF)
                self.assertEqual(native[refused["warning_seq"]]["a2"], ordinal % 1024)
                self.assertLess(refused["helper_return_seq"], refused["failure_count_seq"])
                self.assertLess(refused["failure_count_seq"], refused["warning_seq"])
                self.assertLess(refused["warning_seq"], report["banks"][ordinal // 1024]["count_write_seq"])
                self.assertNotIn(ordinal, {row["ordinal"] for row in report["credits"]})
                self.assertFalse(any(row["kind"] == "write"
                                     and row["addr"] in (refused["descriptor"] + 4, refused["descriptor"] + 8)
                                     for row in native))

    def test_all_refused_can_publish_both_banks_without_any_credit(self):
        plan = range(2048)
        report = verify(seal(native_trace(plan)), expected_refusals=plan)
        self.assertEqual(report["credits"], [])
        self.assertEqual(len(report["refusals"]), 2048)
        self.assertTrue(all(bank["index_write_seq"] is not None for bank in report["banks"]))
        self.assertTrue(report["claims"]["native_complete"])
        self.assertFalse(report["claims"]["all_slots_installed"])

    def test_wait_in_flight_and_helper_only_cuts_are_different(self):
        native = native_trace()
        waiting = verify(seal(native, cut=site(native, "read", 0x8400A052)))
        self.assertEqual(waiting["credits"], [])
        self.assertTrue(all(bank["count_write_seq"] is None for bank in waiting["banks"]))
        self.assertFalse(waiting["claims"]["native_complete"])
        cut = site(native, "helper_return", 0x8400A0E4)
        in_flight = verify(seal(native, cut=cut, done=False))
        self.assertEqual(in_flight["in_flight_ordinal"], 0)
        self.assertEqual(in_flight["credits"], [])
        cut = site(native, "read", 0x8400A098)
        pending = verify(seal(native, cut=cut, done=False))["credits"][0]
        self.assertEqual((pending["initialization"], pending["disposition"]), ("helper-only", "pending"))
        self.assertIsNone(pending["packet_word"])
        disp = disposition(native, 0, known=False)
        disposed = verify(seal(native, cut=cut, dispositions=(disp,)))["credits"][0]
        self.assertEqual(disposed["disposition"], "disposed")
        self.assertIsNone(disposed["pointer_write_seq"])

    def test_pointer_only_pending_or_explicitly_disposed(self):
        native = native_trace()
        for pc, counted in ((0x8400A0C4, False), (0x8400A0C8, True)):
            with self.subTest(pc=pc):
                cut = site(native, "write", pc)
                pending = verify(seal(native, cut=cut, done=False))["credits"][0]
                self.assertEqual((pending["initialization"], pending["publication"], pending["disposition"]),
                                 ("pointer-only", "unobserved", "pending"))
                self.assertEqual(pending["success_count_seq"] is not None, counted)
                self.assertIsNone(pending["control_write_seq"])
                self.assertIsNone(pending["model_dispose_seq"])
                report = verify(seal(native, cut=cut, dispositions=(disposition(native, 0),)))
                self.assertEqual(report["counts"], dict(pending=0, disposed=1, retained=0))
                self.assertIsNotNone(report["credits"][0]["model_dispose_seq"])
                self.assertFalse(report["claims"]["native_complete"])

    def test_second_bank_refusal_does_not_dispose_other_credits(self):
        native = native_trace((1026,))
        cut = site(native, "log", 0x8400A100) + 1
        one, two = disposition(native, 1024), disposition(native, 1025)
        report = verify(seal(native, cut=cut, done=False, dispositions=(one,)), expected_refusals=(1026,))
        self.assertEqual(report["counts"], dict(pending=1, disposed=1, retained=1024))
        self.assertEqual(report["credits"][1025]["initialization"], "installed")
        self.assertEqual(report["credits"][1025]["publication"], "unobserved")
        both = verify(seal(native, cut=cut, dispositions=(one, two)), expected_refusals=(1026,))
        self.assertEqual(both["counts"], dict(pending=0, disposed=2, retained=1024))
        self.assertFalse(both["claims"]["native_complete"])

    def test_first_publication_store_blocks_disposition_before_second(self):
        native = native_trace()
        cut = site(native, "write", 0x8400A11A)
        report = verify(seal(native, cut=cut))
        self.assertEqual(report["counts"], dict(pending=0, disposed=0, retained=1024))
        self.assertEqual(report["credits"][0]["publication"], "started")
        self.assertIsNone(report["banks"][0]["index_write_seq"])
        with self.assertRaisesRegex(LedgerError, "publication has started"):
            verify(seal(native, cut=cut, dispositions=(disposition(native, 0),)))

    def test_duplicate_id_and_encoded_packet_ownership_are_distinct(self):
        for raw, reason in ((skb_at(0), "duplicate skb"), (skb_at(0) + 2**19, "packet ownership")):
            with self.subTest(raw=raw), self.assertRaisesRegex(LedgerError, reason):
                verify(seal(native_trace(ids={1024: raw}), installed=True))
        # Unique IDs and distinct starts still overlap if the fresh pool read moves.
        moved_pool = POOL + (skb_at(0) - skb_at(1)) * 2048 + 4
        with self.assertRaisesRegex(LedgerError, "overlapping packet ownership"):
            verify(seal(native_trace(pools={1: moved_pool}), installed=True))

    def test_truncated_observations_fail_without_an_explicit_valid_cut(self):
        native = native_trace()
        cut = site(native, "write", 0x8400A0C4)
        full = seal(native, installed=True)
        for truncated in (native[:cut], full[:-1], full[:cut] + full[cut+1:]):
            with self.subTest(length=len(truncated)), self.assertRaises(LedgerError):
                verify(truncated)
        # Even falsified contiguous numbering cannot turn the control store into a counter store.
        compacted = [dict(row, seq=i) for i, row in enumerate(full[:cut] + full[cut+1:])]
        with self.assertRaisesRegex(LedgerError, r"write\.pc"):
            verify(compacted)
        wrong_boundary = seal(native, cut=cut, done=False)
        wrong_boundary[-2]["next_pc"] = 0x8400A0C8
        with self.assertRaisesRegex(LedgerError, "stop.next_pc"):
            verify(wrong_boundary)

    def test_swapped_packet_words_fail_even_when_multiset_is_unchanged(self):
        native = native_trace()
        rows = seal(native, installed=True)
        a, b = (site(native, "write", 0x8400A0BC, i) for i in (0, 1024))
        rows[a]["value"], rows[b]["value"] = rows[b]["value"], rows[a]["value"]
        with self.assertRaisesRegex(LedgerError, r"write\.value"):
            verify(rows)
        cut = site(native, "call", 0x8400A0E0, 2)
        one, two = disposition(native, 0), disposition(native, 1)
        one["packet_word"], two["packet_word"] = two["packet_word"], one["packet_word"]
        with self.assertRaisesRegex(LedgerError, "model_dispose.packet_word"):
            verify(seal(native, cut=cut, dispositions=(one, two)))

    def test_false_complete_claims(self):
        native = native_trace()
        # Both pairs and the enable store do not prove that ret executed.
        prefix = seal(native, cut=site(native, "return", 0x8400A158), installed=True)
        self.assertFalse(verify(prefix)["claims"]["native_complete"])
        prefix[-1]["native_complete"] = True
        with self.assertRaisesRegex(LedgerError, "end.native_complete"):
            verify(prefix)
        with self.assertRaisesRegex(LedgerError, "end.all_slots_installed"):
            verify(seal(native_trace((2047,)), installed=True), expected_refusals=(2047,))
        with self.assertRaisesRegex(LedgerError, "end.unpublished_disposition_complete"):
            verify(seal(native, cut=site(native, "write", 0x8400A0C8)))
        with self.assertRaisesRegex(LedgerError, "end.unpublished_disposition_complete"):
            verify(seal(native, cut=site(native, "helper_return", 0x8400A0E4)))

    def test_refusal_is_not_a_credit_or_permission_to_skip_branch_events(self):
        native = native_trace((0,))
        cut = site(native, "read", 0x8400A0EC)
        report = verify(seal(native, cut=cut), expected_refusals=(0,))
        self.assertEqual(report["credits"], [])
        self.assertIsNone(report["refusals"][0]["failure_count_seq"])
        with self.assertRaisesRegex(LedgerError, "without an observed successful"):
            verify(seal(native, cut=cut, dispositions=(disposition(native, 0, known=False),)),
                   expected_refusals=(0,))
        with self.assertRaisesRegex(LedgerError, "unexpected refusal decision"):
            verify(seal(native), expected_refusals=(1,))
        rows = seal(native)
        rows[site(rows, "log", 0x8400A100)]["a2"] = 1
        with self.assertRaisesRegex(LedgerError, "log.a2"):
            verify(rows, expected_refusals=(0,))

    def test_no_double_disposition_or_resuming_native_lane(self):
        native = native_trace()
        cut = site(native, "write", 0x8400A0C8)
        one = disposition(native, 0)
        with self.assertRaisesRegex(LedgerError, "duplicate model disposition"):
            verify(seal(native, cut=cut, dispositions=(one, one)))
        prefix = seal(native, cut=cut, dispositions=(one,))
        trailer = prefix.pop()
        prefix.append(dict(native[cut], seq=len(prefix)))
        prefix.append(dict(trailer, seq=len(prefix)))
        with self.assertRaisesRegex(LedgerError, "expected end"):
            verify(prefix)


if __name__ == "__main__":
    unittest.main()
