import unittest

from w25_lock import Frame, TraceError, certify

HART = 7
DESC = "id-lock"
TARGETS = ("table_slot", "put_total", "producer_cursor", "stat_counter")


def ordinary(*, hart=HART, descriptor=DESC, stats=False):
    # Projected observations only; this does not run or steer guest instructions.
    def event(kind, **fields):
        return {"kind": kind, "hart": hart, **fields}

    def port(kind, role, **fields):
        return event(kind, role=role, descriptor=descriptor, width=4, **fields)

    payload = (hart & 0xff) << 8
    events = [
        event("call", src="caller", dst="put", continuation="caller.resume"),
        event("call", src="put", dst="acquire", continuation="put.resume", descriptor=descriptor),
        event("call", src="acquire", dst="hart_id", continuation="acquire.resume"),
        event("return", src="hart_id", dst="acquire", continuation="acquire.resume", a0=hart),
        port("request_store", "acquire", word=0x40 | payload),
        port("status_attempt", "acquire"),
        port("status_retired", "acquire", word=0x10000 | payload),
        event("return", src="acquire", dst="put", continuation="put.resume", a0=0),
        event("bookkeeping", role="put", target="table_slot", width=2),
        event("bookkeeping", role="put", target="put_total", width=4),
        event("bookkeeping", role="put", target="producer_cursor", width=2),
    ]
    if stats:
        events.append(event("bookkeeping", role="put", target="stat_counter", width=4))
    return events + [
        event("tail", src="put", dst="release", continuation="caller.resume", descriptor=descriptor),
        event("call", src="release", dst="hart_id", continuation="release.resume"),
        event("return", src="hart_id", dst="release", continuation="release.resume", a0=hart),
        port("release_store", "release", word=payload),
        event("return", src="release", dst="caller", continuation="caller.resume", a0=0),
    ]


def where(events, kind, **fields):
    return next(i for i, e in enumerate(events)
                if e["kind"] == kind and all(e.get(k) == v for k, v in fields.items()))


def edit(events, i, **fields):
    return events[:i] + [{**events[i], **fields}] + events[i + 1:]


class LockHistoryTests(unittest.TestCase):
    def check(self, events, **policy):
        return certify(events, hart=HART, descriptor=DESC, **policy)

    def test_ordinary_return_with_and_without_stats(self):
        for hart, stats in ((0, False), (0, True), (7, False), (7, True)):
            with self.subTest(hart=hart, stats=stats):
                events = ordinary(hart=hart, stats=stats)
                c = certify(events, hart=hart, descriptor=DESC, stats_enabled=stats)
                self.assertEqual((c.outcome, c.events_checked), ("returned", len(events)))
                self.assertEqual((c.hart, c.descriptor), (hart, DESC))
                self.assertEqual(c.original_continuation, "caller.resume")
                self.assertEqual(c.open_frames, ())
                self.assertTrue(c.request_store_seen)
                self.assertTrue(c.status_read_attempted)
                self.assertEqual(c.retired_status_word, 0x10000 | (hart << 8))
                self.assertTrue(c.acquire_returned)
                self.assertEqual(c.bookkeeping, TARGETS if stats else TARGETS[:3])
                self.assertTrue(c.bookkeeping_complete)
                self.assertTrue(c.cpu_release_store_seen)

    def test_explicit_pending_stop_only_at_unretired_attempt(self):
        events = ordinary()
        at = where(events, "status_attempt")
        stop = dict(kind="pending_stop", hart=HART, descriptor=DESC, role="acquire")
        pending = events[:at + 1] + [stop]
        c = self.check(pending)
        self.assertEqual(c.outcome, "pending")
        self.assertEqual(c.open_frames, (Frame("put", "caller", "caller.resume"),
                                         Frame("acquire", "put", "put.resume")))
        self.assertTrue(c.request_store_seen)
        self.assertTrue(c.status_read_attempted)
        self.assertIsNone(c.retired_status_word)
        self.assertFalse(c.acquire_returned)
        self.assertEqual(c.bookkeeping, ())
        self.assertFalse(c.bookkeeping_complete)
        self.assertFalse(c.cpu_release_store_seen)
        for bad in (events[:at] + [stop], events[:at + 2] + [stop],
                    pending + [events[at + 1]], pending + [stop],
                    pending + events[-2:], pending[:-1] + [{**stop, "word": 0}]):
            with self.subTest(last=bad[-1]), self.assertRaises(TraceError):
                self.check(bad, allow_prefix=True)

    def test_each_proper_prefix_has_only_observed_milestones(self):
        events = ordinary(stats=True)
        request = where(events, "request_store")
        attempt = where(events, "status_attempt")
        retired = where(events, "status_retired")
        acquired = where(events, "return", src="acquire")
        stats = where(events, "bookkeeping", target="stat_counter")
        release = where(events, "release_store")
        for end in range(len(events)):
            with self.subTest(end=end):
                with self.assertRaises(TraceError) as err:
                    self.check(events[:end], stats_enabled=True)
                self.assertEqual(err.exception.index, end)
                c = self.check(events[:end], stats_enabled=True, allow_prefix=True)
                self.assertEqual((c.outcome, c.events_checked), ("prefix", end))
                self.assertEqual(c.request_store_seen, end > request)
                self.assertEqual(c.status_read_attempted, end > attempt)
                self.assertEqual(c.retired_status_word, 0x10700 if end > retired else None)
                self.assertEqual(c.acquire_returned, end > acquired)
                writes = tuple(e["target"] for e in events[:end] if e["kind"] == "bookkeeping")
                self.assertEqual(c.bookkeeping, writes)
                self.assertEqual(c.bookkeeping_complete, end > stats)
                self.assertEqual(c.cpu_release_store_seen, end > release)
                if end > release:
                    self.assertEqual(c.open_frames, (Frame("release", "caller", "caller.resume"),))

    def test_prefix_cannot_jump_to_bookkeeping_or_release(self):
        events = ordinary(stats=True)
        release = where(events, "release_store")
        for end in range(release):
            with self.subTest(end=end), self.assertRaises(TraceError):
                self.check(events[:end] + events[release:], stats_enabled=True, allow_prefix=True)
        retired = where(events, "status_retired")
        first_write = where(events, "bookkeeping")
        with self.assertRaises(TraceError):
            self.check(events[:retired + 1] + [events[first_write]], stats_enabled=True, allow_prefix=True)

    def test_nested_continuations_and_tail_inheritance(self):
        events = ordinary()
        tail = where(events, "tail")
        release_frame = Frame("release", "caller", "caller.resume")
        before = self.check(events[:tail], allow_prefix=True)
        after = self.check(events[:tail + 1], allow_prefix=True)
        inside = self.check(events[:tail + 2], allow_prefix=True)
        self.assertEqual(before.open_frames, (Frame("put", "caller", "caller.resume"),))
        self.assertEqual(after.open_frames, (release_frame,))
        self.assertEqual(inside.open_frames, (release_frame, Frame("hart_id", "release", "release.resume")))
        acquire_leaf = where(events, "return", src="hart_id", dst="acquire")
        release_leaf = where(events, "return", src="hart_id", dst="release")
        final = where(events, "return", src="release")
        for i, fields in (
            (where(events, "call", dst="acquire"), {"continuation": "caller.resume"}),
            (acquire_leaf, {"dst": "put"}),
            (acquire_leaf, {"a0": HART ^ 4}),
            (where(events, "return", src="acquire"), {"a0": 1}),
            (tail, {"kind": "call"}),
            (tail, {"continuation": "new-link"}),
            (release_leaf, {"continuation": "acquire.resume"}),
            (release_leaf, {"a0": HART ^ 4}),
            (final, {"dst": "put"}),
            (final, {"continuation": "put.resume"}),
            (final, {"a0": 1}),
        ):
            with self.subTest(i=i, fields=fields):
                with self.assertRaises(TraceError) as err:
                    self.check(edit(events, i, **fields), allow_prefix=True)
                self.assertEqual(err.exception.index, i)

    def test_hart_and_descriptor_swaps(self):
        events = ordinary()
        for i, e in enumerate(events):
            changes = [{"hart": HART ^ 4}]  # Same low two bits, still a different hart.
            if "descriptor" in e:
                changes += [{"descriptor": "other-lock"}, {"descriptor": HART, "hart": DESC}]
            for fields in changes:
                with self.subTest(i=i, fields=fields), self.assertRaises(TraceError):
                    self.check(edit(events, i, **fields))
        with self.assertRaises(TraceError):
            self.check(ordinary(descriptor="other-lock"))

    def test_retired_status_checks_bit_16_and_full_identity(self):
        events = ordinary()
        i = where(events, "status_retired")
        # Negative observations end at the bad status; no failed path is run.
        for word in (0, 0x0700, 0x10300, 0x10701 + (1 << 32), -1, None, True):
            with self.subTest(word=word), self.assertRaises(TraceError):
                self.check(edit(events[:i + 1], i, word=word), allow_prefix=True)
        # Native identity compares the byte with full mhartid, not its low byte.
        wide_hart = 0x107
        with self.assertRaises(TraceError):
            certify(ordinary(hart=wide_hart)[:i + 1], hart=wide_hart,
                    descriptor=DESC, allow_prefix=True)
        c = self.check(edit(events, i, word=0x80010701))
        self.assertEqual(c.retired_status_word, 0x80010701)

    def test_port_event_shapes_and_payloads(self):
        events = ordinary()
        request = where(events, "request_store")
        attempt = where(events, "status_attempt")
        release = where(events, "release_store")
        for i, fields in ((request, {"word": 0x0700}), (request, {"width": 2}),
                          (attempt, {"word": 0}), (attempt, {"role": "release"}),
                          (release, {"word": 0x0740}), (release, {"width": 2}),
                          (release, {"kind": "status_retired"}), (release, {"role": "acquire"})):
            with self.subTest(i=i, fields=fields), self.assertRaises(TraceError):
                self.check(edit(events, i, **fields))

    def test_no_missing_or_duplicate_events(self):
        events = ordinary(stats=True)
        for i in range(len(events)):
            for operation, bad in (("omit", events[:i] + events[i + 1:]),
                                   ("repeat", events[:i] + [events[i]] + events[i:])):
                with self.subTest(i=i, operation=operation), self.assertRaises(TraceError):
                    self.check(bad, stats_enabled=True)

    def test_bookkeeping_order_width_and_stats_policy(self):
        events = ordinary()
        i = where(events, "bookkeeping", target="put_total")
        swapped = events[:i] + [events[i + 1], events[i]] + events[i + 2:]
        for bad, stats in ((swapped, False), (edit(events, i, width=2), False),
                           (events, True), (ordinary(stats=True), False)):
            with self.subTest(stats=stats), self.assertRaises(TraceError):
                self.check(bad, stats_enabled=stats)


if __name__ == "__main__":
    unittest.main()
