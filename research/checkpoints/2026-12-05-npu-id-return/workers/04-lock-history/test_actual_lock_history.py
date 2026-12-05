import json
import os
import unittest
from copy import deepcopy
from types import SimpleNamespace

from actual_lock_history import _project, actual_inputs
from w25_lock import TraceError, certify


def sync_events(obs):
    obs["events"] = [row[1:] for row in obs["detail"]]
    return obs


def sample():
    """Synthetic observation metadata for the join, not a guest run or receipt."""
    p = SimpleNamespace(PUBLIC=0x84004b96, SITE=0x84004baa, EPILOGUE=0x84004c04,
                        POP=0x84004c16, ACQUIRE=0x840064b4, RELEASE=0x8400651c, HARTID=0x84004212)
    req, status, release = 0x3000, 0x3004, 0x3008  # Mock fixture coordinates.
    r = SimpleNamespace(p=p, CALLER=0x1000, SP=0x2000, PUTLOCK=0x4000, COUNT=0x4010,
                        PROD=0x4014, TABLE_AT=0x4100, STATS=0x4200,
                        ports=lambda *args: (req, status, release))
    s = SimpleNamespace(put_hart=7, put_slot=3, producer=3, stats=False)
    k = r.CALLER + 8
    pcs = [r.CALLER, r.CALLER + 4, p.PUBLIC, 0x84004ba6, p.ACQUIRE, 0x840064bc,
           p.HARTID, p.HARTID + 4, 0x840064c0, 0x840064f2, 0x840064f4, 0x840064f6,
           0x84006516, p.SITE, 0x84004be8, 0x84004bf4, 0x84004bf8, p.EPILOGUE,
           0x84004c12, p.RELEASE, 0x84006524, p.HARTID, p.HARTID + 4, 0x84006528,
           0x84006554, 0x84006556, 0x8400655a]
    marks = [["public", p.PUBLIC, k, r.SP, 1],
             ["acquire", p.ACQUIRE, p.SITE, r.SP - 16, r.PUTLOCK],
             ["acquire-return", p.SITE, p.SITE, r.SP - 16, 0],
             ["epilogue", p.EPILOGUE, p.SITE, r.SP - 16, 0],
             ["release", p.RELEASE, k, r.SP, r.PUTLOCK],
             ["caller", k, k, r.SP, 0]]
    detail = [[0x840064c0, "r", r.PUTLOCK, 4, s.put_slot],
              [0x840064f2, "w", req, 4, 0x740],
              [0x840064f4, "r", status, 4, 0x10700],
              [0x84004be8, "w", r.TABLE_AT + 2 * s.producer, 2, 1],
              [0x84004bf4, "w", r.COUNT, 4, 2],
              [0x84004bf8, "w", r.PROD, 2, 4],
              [0x84006528, "r", r.PUTLOCK, 4, s.put_slot],
              [0x84006554, "w", release, 4, 0x700]]
    return r, s, sync_events(dict(pcs=pcs, marks=marks, detail=detail, ret=0, halt=None, identities=2))


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        self.r, self.s, self.full = sample()

    def project(self, obs):
        return _project(self.r, obs, self.s, child=False, body_size=0)

    def check(self, obs):
        return certify(self.project(obs), hart=7, descriptor="id-lock")

    def test_retirement_needs_both_callback_and_successor(self):
        c = self.check(self.full)
        self.assertEqual((c.outcome, c.retired_status_word), ("returned", 0x10700))
        self.assertTrue(c.acquire_returned)
        self.assertTrue(c.cpu_release_store_seen)
        without_next = deepcopy(self.full)
        without_next["pcs"].remove(0x840064f6)
        without_read = deepcopy(self.full)
        del without_read["detail"][2]
        for broken in (without_next, sync_events(without_read)):
            with self.assertRaises(ValueError):
                self.project(broken)

        # The observed word is not replaced by the expected fixture constant.
        other_word = deepcopy(self.full)
        other_word["detail"][2][-1] = 0x80010701
        self.assertEqual(self.check(sync_events(other_word)).retired_status_word, 0x80010701)
        other_word["marks"][2][-1] = 1
        self.assertEqual(self.project(other_word)[6]["kind"], "status_retired")
        with self.assertRaises(TraceError):
            self.check(other_word)

    def test_stop_requires_explicit_halt_and_no_consumed_read(self):
        cut = 0x840064f4
        f = self.full
        pending = sync_events(dict(pcs=f["pcs"][:f["pcs"].index(cut)], marks=f["marks"][:2],
                                   detail=f["detail"][:2], halt=cut, ret=None, identities=1))
        c = self.check(pending)
        self.assertEqual(c.outcome, "pending")
        self.assertTrue(c.status_read_attempted)
        self.assertIsNone(c.retired_status_word)
        self.assertFalse(c.acquire_returned)
        self.assertFalse(c.cpu_release_store_seen)
        self.assertEqual(self.project(pending)[:-1], self.project(f)[:6])
        for broken in ({**pending, "halt": None}, {**pending, "pcs": pending["pcs"] + [cut]},
                       sync_events({**pending, "detail": f["detail"][:3]})):
            with self.assertRaises(ValueError):
                self.project(broken)

    def test_rejects_wrong_pc_link_and_duplicate_raw_access(self):
        wrong_pc = deepcopy(self.full)
        wrong_pc["detail"][-1][0] = 0x84006556  # Same target and value, but not the store.
        wrong_link = deepcopy(self.full)
        wrong_link["marks"][-2][2] = self.r.p.SITE
        missing_ret = deepcopy(self.full)
        del missing_ret["pcs"][missing_ret["pcs"].index(0x84006524) + 2]
        duplicated = deepcopy(self.full)
        duplicated["detail"].insert(1, duplicated["detail"][1][:])
        for broken in (sync_events(wrong_pc), wrong_link, missing_ret, sync_events(duplicated)):
            with self.assertRaises(ValueError):
                self.project(broken)


@unittest.skipUnless(os.environ.get("W25_ACTUAL") == "1", "requires the verified local W25 sandbox")
class ActualLockHistoryTests(unittest.TestCase):
    def test_observed_normal_and_status_stop_histories(self):
        got = actual_inputs()
        json.dumps(got)
        self.assertEqual((got["normal_histories"], got["pending_histories"]), (8, 8))
        self.assertIs(got["physical"], False)
        self.assertIs(got["engine_retirement_observed"], False)
        self.assertEqual(set(got["cases"]), {f"h{h}:{k}" for h in (0, 7) for k in ("empty", "middle")})
        for h in (0, 7):
            for k, stats in (("empty", False), ("middle", True)):
                case = got["cases"][f"h{h}:{k}"]
                self.assertEqual(set(case), {"parent", "child"})
                for name, pair in case.items():
                    with self.subTest(hart=h, stats=stats, image=name):
                        normal, pending = pair["normal"], pair["pending"]
                        calls = [["caller", "put"], ["put", "acquire"], ["acquire", "hart_id"]]
                        writes = ["table_slot", "put_total", "producer_cursor"]
                        if stats:
                            writes.append("stat_counter")
                        self.assertEqual((normal["outcome"], pending["outcome"]), ("returned", "pending"))
                        self.assertEqual((normal["events_checked"], pending["events_checked"]), (16 + int(stats), 7))
                        self.assertEqual(normal["calls"], calls + [["release", "hart_id"]])
                        self.assertEqual(pending["calls"], calls)
                        self.assertEqual(normal["hart_id_returns"], [["acquire", h], ["release", h]])
                        self.assertEqual(pending["hart_id_returns"], [["acquire", h]])
                        self.assertEqual(normal["retired_status_word"], 0x10000 | (h << 8))
                        self.assertIsNone(pending["retired_status_word"])
                        self.assertEqual((normal["bookkeeping"], pending["bookkeeping"]), (writes, []))
                        self.assertEqual((normal["open_frames"], pending["open_frames"]), ([], ["put", "acquire"]))
                        for row, complete in ((normal, True), (pending, False)):
                            self.assertEqual((row["hart"], row["stats"]), (h, stats))
                            self.assertEqual((row["request_stores"], row["status_attempts"]), (1, 1))
                            self.assertEqual((row["status_reads"], row["cpu_release_stores"]), (int(complete),) * 2)
                            for flag in ("acquire_returned", "tail_to_release", "caller_returned"):
                                self.assertIs(row[flag], complete)


if __name__ == "__main__":
    unittest.main()
