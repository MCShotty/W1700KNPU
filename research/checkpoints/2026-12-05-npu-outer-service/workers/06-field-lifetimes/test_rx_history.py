"""Contract and differential tests with hand-specified history fragments."""
import unittest

from rx_history import Case, Event, Forward, Pop, Slot, compare, expected_history


ALL_ONES = 0xffffffff
META = bytes(range(16))
OTHER_META = bytes(range(16, 32))
READS = ((4, 4), (1, 1), (12, 2))  # deliberately not sorted; includes three widths
VALUES = (0x07060504, 1, 0x0d0c)
OTHER_VALUES = (0x17161514, 0x11, 0x1d1c)
POSTED = 0x80000021


def r(key, value, width=4, role="source"):
    return Event(role, "read", key, width, value)


def w(key, value):
    return Event("source", "write", key, 4, value)


def edge(role, op, key, value=None):
    return Event(role, op, key, 0, value)


def begin(ring, cursor, budget):
    key = f"ring[{ring}]"
    return [edge("source", "enter", "invocation", (ring, budget)),
            r(key + ".cursor", cursor), r(key + ".descriptors_ref", key + ".descriptors")]


def end(ring, cursor, result):
    return [w(f"ring[{ring}].cursor", cursor), edge("source", "return", "invocation", result)]


def idle_probe(ring, index, status=0, flag=0):
    return [r(f"ring[{ring}].slot[{index}].status", status), r("diagnostic.empty_flag", flag)]


def ready_prefix(ring, index, status, attempted, old, popped):
    key = f"ring[{ring}]"
    d = f"{key}.slot[{index}]"
    return [r(d + ".status", status), r(key + ".stats_ref", key + ".stats"),
            r(key + ".stats.attempted", attempted),
            w(key + ".stats.attempted", (attempted + 1) & ALL_ONES),
            r("pool.ref", "pool"), r(d + ".buffer", old), edge("pop", "call", "id"),
            edge("pop", "return", "id", popped)]


def replaced_record(ring, index, attempted, old, new, *, status=POSTED, length=0x21,
                    signed_old=None, before=0, after=0, values=VALUES, result=0):
    d = f"ring[{ring}].slot[{index}]"
    meta = d + ".metadata"
    args = (old, length, old if signed_old is None else signed_old, meta, "invocation.band_out", before)
    return (ready_prefix(ring, index, status, attempted, old, new)
            + [r("pool.ref", "pool"), w(d + ".buffer", new), w(d + ".status", 0x800),
               edge("forward", "call", d, args)]
            + [r(f"{meta}+0x{offset:02x}", value, width, "forward")
               for (offset, width), value in zip(READS, values)]
            + [edge("forward", "return", d, (result, after))])


def no_id_record(ring, index, attempted, old, no_id, total):
    key = f"ring[{ring}]"
    return (ready_prefix(ring, index, POSTED, attempted, old, ALL_ONES)
            + [r(key + ".stats_ref", key + ".stats"), r("global.no_id_total", total),
               r(key + ".stats.no_id", no_id), w(key + ".stats.no_id", (no_id + 1) & ALL_ONES),
               w("global.no_id_total", (total + 1) & ALL_ONES),
               w(f"{key}.slot[{index}].status", 0x800)])


def publish(ring, last, band_and_count=None):
    result = [w(f"ring[{ring}].published_index", last)]
    if band_and_count is not None:
        result += [edge("publisher", "call", "band", band_and_count), edge("publisher", "return", "band")]
    return result


def two_records():
    # Initial budget zero still attempts ready slots. Ring 1 wraps and then sees an empty slot.
    case = Case(1, 0, 1023, {1023: Slot(0x81233456, 65534, META), 0: Slot(0x80000007, 18, OTHER_META)},
                (Pop(0, Forward(READS, result=11, band_after=1)), Pop(3, Forward(READS))),
                stats=((333, 99), (ALL_ONES, 4)))
    history = (begin(1, 1023, 0)
               + replaced_record(1, 1023, ALL_ONES, 65534, 0, status=0x81233456, length=0x3456,
                                 signed_old=-2, after=1, result=11)
               + replaced_record(1, 0, 0, 18, 3, status=0x80000007, length=7,
                                 before=1, after=1, values=OTHER_VALUES)
               + idle_probe(1, 1) + publish(1, 0, (1, 2)) + end(1, 1, 1))
    return case, history


def edit(history, index, **changes):
    result = list(history)
    result[index] = history[index]._replace(**changes)
    return result


def find(history, op, field):
    return next(i for i, item in enumerate(history) if item.op == op and item.field == field)


class LifecycleTests(unittest.TestCase):
    def assert_match(self, case, history):
        report = compare(case, tuple(history), history)
        self.assertTrue(report.passed, report)
        self.assertEqual(report.status, "match")

    def test_busy_status_does_not_advance_to_next_ready_slot(self):
        case = Case(1, 4, 33, {33: Slot(0x7fff0031, 5), 34: Slot(POSTED, 9, META)}, empty_flag=2)
        history = begin(1, 33, 4) + idle_probe(1, 33, 0x7fff0031, 2) + end(1, 33, 0)
        self.assert_match(case, history)
        bad = history[:5] + [r("ring[1].slot[34].status", POSTED)] + history[5:]
        self.assertFalse(compare(case, history, bad).passed)

    def test_empty_saves_cursor_but_never_publishes(self):
        for flag in (0, 1):
            with self.subTest(flag=flag):
                case = Case(0, 12, 13, empty_flag=flag)
                history = begin(0, 13, 12) + idle_probe(0, 13, flag=flag)
                if flag == 1:
                    history += [edge("diagnostic", "call", "empty", (150,)),
                                edge("diagnostic", "return", "empty")]
                self.assert_match(case, history + end(0, 13, 0))
                self.assertFalse(compare(case, [], []).passed)

    def test_multi_record_wrap_uses_per_slot_metadata_and_ring_stats(self):
        self.assert_match(*two_records())

    def test_matching_busy_helper_prefix_is_not_a_completed_history(self):
        case, history = two_records()
        prefix = history[:find(history, "read", "ring[1].slot[1023].metadata+0x04") + 1]
        report = compare(case, prefix, prefix)
        self.assertEqual(report.status, "incomplete")
        self.assertFalse(report.passed)
        self.assertIsNone(report.reference_to_candidate)
        self.assertEqual(report.contract_to_candidate.index, len(prefix))
        self.assertEqual(report.contract_to_candidate.left.field, "ring[1].slot[1023].metadata+0x01")
        self.assertIsNone(report.contract_to_candidate.right)
        self.assertEqual(compare(case, prefix, prefix[:-1]).status, "mismatch")

    def test_no_id_rearms_without_even_a_same_value_buffer_store(self):
        case = Case(0, 3, 1023, {1023: Slot(POSTED, 75), 0: Slot(POSTED, 76)}, (Pop(None),),
                    stats=((502, ALL_ONES), (61, 29)), no_id_total=ALL_ONES)
        history = (begin(0, 1023, 3) + no_id_record(0, 1023, 502, 75, ALL_ONES, ALL_ONES)
                   + publish(0, 1023) + end(0, 0, 1))
        self.assert_match(case, history)
        i = find(history, "write", "ring[0].slot[1023].status")
        bad = history[:i] + [w("ring[0].slot[1023].buffer", 75)] + history[i:]
        report = compare(case, history, bad)
        self.assertFalse(report.passed)
        self.assertEqual(report.reference_to_candidate.index, i)
        total = find(history, "read", "global.no_id_total")
        bad = list(history)
        bad[total], bad[total + 1] = bad[total + 1], bad[total]
        self.assertEqual(compare(case, history, bad).reference_to_candidate.index, total)

    def test_no_id_on_eighth_and_just_after_full_batch(self):
        order = (1017, 1018, 1019, 1020, 1021, 1022, 1023, 0, 1, 2)
        for successes in (7, 8):
            with self.subTest(successes=successes):
                slots = {index: Slot(POSTED, 200 + j, META) for j, index in enumerate(order)}
                pops = tuple(Pop(600 + j, Forward(READS, band_after=1 if j == 0 else None))
                             for j in range(successes)) + (Pop(None),)
                case = Case(1, 16, 1017, slots, pops, ((777, 511), (40, 9)), no_id_total=12)
                history = begin(1, 1017, 16)
                for j in range(successes):
                    history += replaced_record(1, order[j], 40 + j, 200 + j, 600 + j,
                                               before=0 if j == 0 else 1, after=1)
                if successes == 8:
                    history += publish(1, 0, (1, 8))
                refused = order[successes]
                history += no_id_record(1, refused, 40 + successes, 200 + successes, 9, 12)
                history += publish(1, refused, (1, 7) if successes == 7 else None)
                history += end(1, order[successes + 1], 1)
                self.assert_match(case, history)

                if successes == 7:
                    i = find(history, "call", "band")
                    bad = edit(history, i, value=(1, 8))
                else:
                    i = len(history) - 2  # after the second source index, before cursor save
                    bad = (history[:i] + [edge("publisher", "call", "band", (1, 0)),
                                          edge("publisher", "return", "band")] + history[i:])
                self.assertEqual(compare(case, history, bad).reference_to_candidate.index, i)

    def test_immediate_forward_refusal_is_not_allocation_refusal(self):
        case = Case(0, 6, 9, {9: Slot(POSTED, 65535), 10: Slot(POSTED, 60)},
                    (Pop(57, Forward((), result=ALL_ONES)),), stats=((13, 5), (46, 7)))
        history = (begin(0, 9, 6)
                   + replaced_record(0, 9, 13, 65535, 57, signed_old=-1, values=(), result=ALL_ONES)
                   + [edge("put", "call", "old_id", (65535,)), edge("put", "return", "old_id")]
                   + publish(0, 9) + end(0, 10, 1))
        self.assert_match(case, history)

    def test_budget_cap_and_exact_batch_boundary(self):
        slots = {i: Slot(POSTED, i, META) for i in range(1, 130)}
        pops = tuple(Pop(2000 + i, Forward(READS)) for i in range(128))
        history = expected_history(Case(0, 300, 1, slots, pops))
        self.assertEqual([e.value for e in history if e.field == "ring[0].published_index"],
                         list(range(8, 129, 8)))
        self.assertEqual([e.value for e in history if e.role == "publisher" and e.op == "call"],
                         [(0, 8)] * 16)
        self.assertNotIn(r("ring[0].slot[129].status", POSTED), history)
        self.assertEqual(list(history[-2:]), end(0, 129, 1))

    def test_first_difference_and_independent_oracle(self):
        case, good = two_records()
        desc = "ring[1].slot[1023]"
        status = find(good, "read", desc + ".status")
        buf = find(good, "write", desc + ".buffer")
        rearm = find(good, "write", desc + ".status")
        meta = find(good, "read", desc + ".metadata+0x04")
        narrow = find(good, "read", desc + ".metadata+0x01")
        stats = find(good, "write", "ring[1].stats.attempted")
        index_store = find(good, "write", "ring[1].published_index")
        reordered = list(good)
        reordered[buf], reordered[rearm] = reordered[rearm], reordered[buf]
        swapped_reads = list(good)
        swapped_reads[meta], swapped_reads[narrow] = swapped_reads[narrow], swapped_reads[meta]
        early_publish = list(good)
        early_publish.insert(meta, early_publish.pop(index_store))
        mutants = (
            ("no status check", status, good[:status] + good[status + 1:]),
            ("wrong slot checked", status, edit(good, status, field="ring[1].slot[0].status")),
            ("wrong ring counter", stats, edit(good, stats, field="ring[0].stats.attempted")),
            ("wrong replacement", buf, edit(good, buf, value=65534)),
            ("rearm before replacement", buf, reordered),
            ("dropped metadata read", meta, good[:meta] + good[meta + 1:]),
            ("wrong slot metadata", meta, edit(good, meta, field="ring[1].slot[0].metadata+0x04")),
            ("wrong reader", meta, edit(good, meta, role="source")),
            ("wrong byte value", meta, edit(good, meta, value=0x04050607)),
            ("wrong width", narrow, edit(good, narrow, width=2)),
            ("reordered reads", meta, swapped_reads),
            ("early index publication", meta, early_publish),
            ("trailing event", len(good), good + [good[-1]]),
        )
        for description, index, bad in mutants:
            with self.subTest(description=description):
                report = compare(case, good, bad)
                self.assertEqual(report.status, "mismatch")
                self.assertEqual(report.reference_to_candidate.index, index)
                self.assertEqual(report.contract_to_candidate.index, index)
                self.assertIsNone(report.contract_to_reference)
                identical_bug = compare(case, bad, bad)
                self.assertIsNone(identical_bug.reference_to_candidate)
                self.assertFalse(identical_bug.passed)
                self.assertEqual(identical_bug.contract_to_reference.index, index)


if __name__ == "__main__":
    unittest.main()
