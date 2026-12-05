"""Standard-library adapter checks, plus opt-in checks of the published inputs."""

import json
import os
import unittest

from actual_put_oracle import _audit, _frame, _owned_fixture, actual_inputs
from w25_put import FixtureError, TraceMismatch

_RAM, _PAGE, _PORT = 0x3E900000, 0x46240000, 0x1EC03000
_RAW = 0xA5C30002
_PORTS = (0x1EC0318C, 0x1EC0340C, 0x1EC0360C)  # ordinary h1, descriptor 0xa3


def _pages(present: bool, *, after: bool = False) -> dict[int, bytes]:
    ram = bytearray(b"\x6d" * 0x5000)
    for offset, literal in ((0xBC0, "04000000"), (0x1B84, "80002446"),
                            (0x1B94, "0000" if after else "0300"), (0x1BB4, "0100"),
                            (0x1BB0, "00000000" if after else "ffffffff"), (0x1BC4, "a3000000"),
                            (0x1F08, "0040903e" if present else "00000000"),
                            (0x404C, "00000000" if present and after else "ffffffff")):
        data = bytes.fromhex(literal)
        ram[offset:offset + len(data)] = data
    table = bytearray(b"\x5a" * 0x1000)
    table[0x7F:0x89] = bytes.fromhex("93 c7c8 0000 0100 " + ("0200" if after else "dead") + " 64")
    port = bytearray(0x1000)
    port[0x40C:0x410] = bytes.fromhex("00010100")
    if after:
        port[0x18C:0x190] = bytes.fromhex("40010000")
        port[0x60C:0x610] = bytes.fromhex("00010000")
    return {_RAM: bytes(ram), _PAGE: bytes(table), _PORT: bytes(port)}


def _known(present: bool):
    before = _pages(present)
    f = _owned_fixture(before, _RAW, slots=4, consumer=1, resident=(0, 1), owned=frozenset({2, 3}))
    frame = _frame(f, before[_PORT], 1, 0xA3, _PORTS)
    # Literal guest-shaped records, not produced by either oracle. These are
    # test data for the adapter, not executions or claims about helper PCs.
    detail = [
        [0x840064C4, "r", 0x3E901BC4, 4, 0xA3],
        [0x840064F0, "w", 0x1EC0318C, 4, 0x140],
        [0x840064F4, "r", 0x1EC0340C, 4, 0x10100],
        [0x84004BAA, "r", 0x3E901B94, 2, 3],
        [0x84004BB2, "r", 0x3E900BC0, 4, 4],
        [0x84004BBC, "r", 0x3E901B84, 4, 0x46240080],
        [0x84004BCA, "r", 0x3E901BB0, 4, 0xFFFFFFFF],
        [0x84004BE4, "r", 0x3E901F08, 4, 0x3E904000 if present else 0],
        [0x84004BE8, "w", 0x46240086, 2, 2],
        [0x84004BF4, "w", 0x3E901BB0, 4, 0],
        [0x84004BF8, "w", 0x3E901B94, 2, 0],
    ]
    if present:
        detail.extend(([0x84004BFE, "r", 0x3E90404C, 4, 0xFFFFFFFF],
                       [0x84004C02, "w", 0x3E90404C, 4, 0]))
    detail.extend(([0x8400652C, "r", 0x3E901BC4, 4, 0xA3],
                   [0x84006554, "w", 0x1EC0360C, 4, 0x100]))
    marks = [
        ["public", 0x84004B96, 0x46510008, 0x46442E00, _RAW],
        ["acquire", 0x840064B4, 0x84004BAA, 0x46442DF0, 0x3E901BC4],
        ["acquire-return", 0x84004BAA, 0x84004BAA, 0x46442DF0, 0],
        ["epilogue", 0x84004C04, 0x84004BAA, 0x46442DF0, 0],
        ["release", 0x8400651C, 0x46510008, 0x46442E00, 0x3E901BC4],
        ["caller", 0x46510008, 0x46510008, 0x46442E00, 0],
    ]
    pcs = [0x46510000, 0x46510004, 0x84004B96, 0x840064B4, *(d[0] for d in detail[:-2]),
           0x84004C04, 0x8400651C, *(d[0] for d in detail[-2:])]
    return f, frame, dict(halt=None, ret=0, identities=2, marks=marks, pcs=pcs, detail=detail,
                          events=[d[1:] for d in detail], after=_pages(present, after=True))


def _flip(pages: dict[int, bytes], base: int, offset: int) -> None:
    data = pages[base]
    pages[base] = data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]


class AdapterTests(unittest.TestCase):
    def test_projects_ordinary_records(self):
        for present in (False, True):
            with self.subTest(stats=present):
                f, frame, guest = _known(present)
                self.assertEqual(f.ledger.live_slots, frozenset({1, 2}))
                trace = _audit(f, guest, frame)
                self.assertEqual(len(trace.events), 12 if present else 10)

    def test_ownership_and_space_must_preexist_execution(self):
        args = dict(slots=4, consumer=1, resident=(0, 1), owned=frozenset({2, 3}))
        for change in (dict(owned=None), dict(owned=frozenset({2})), dict(resident=None),
                       dict(resident=(0, 2)), dict(resident=(1, 0)),
                       dict(resident=(0, 1, 2, 3), owned=frozenset())):
            with self.subTest(change=change), self.assertRaises(FixtureError):
                _owned_fixture(_pages(True), _RAW, **(args | change))
        with self.assertRaises(FixtureError):  # already resident
            _owned_fixture(_pages(True), 0xA5C30001, **args)
        f, _, _ = _known(True)
        pages = _pages(True)
        _flip(pages, _PORT, 0x40C)
        with self.assertRaisesRegex(FixtureError, "normal matching status"):
            _frame(f, pages[_PORT], 1, 0xA3, _PORTS)  # preflight only; no guest execution

    def test_never_drops_an_access_by_address(self):
        f, frame, guest = _known(False)
        guest["detail"].insert(-2, [0x84004BE8, "r", 0x1EC0340C, 4, 0x10100])
        guest["events"] = [d[1:] for d in guest["detail"]]
        with self.assertRaisesRegex(TraceMismatch, "event"):
            _audit(f, guest, frame)
        f, frame, guest = _known(False)
        guest["detail"][3][0] = 0x46510000  # same data, outside the bookkeeping phase
        with self.assertRaisesRegex(TraceMismatch, "unique ordered phase"):
            _audit(f, guest, frame)

    def test_wrong_width_even_with_correct_after(self):
        for i in (8, 9, 10, 12):  # slot, total, producer and present-stat stores
            with self.subTest(access=i):
                f, frame, guest = _known(True)
                guest["detail"][i][3] ^= 6  # 2 -> 4 or 4 -> 2
                guest["events"] = [d[1:] for d in guest["detail"]]
                with self.assertRaisesRegex(TraceMismatch, "event"):
                    _audit(f, guest, frame)

    def test_full_final_pages_and_adjacent_bytes(self):
        for base, offset in ((_PAGE, 0x7F), (_PAGE, 0x88), (_PAGE, 0x80), (_PAGE, 0xFFF),
                             (_RAM, 0x1B96), (_RAM, 0x1BB4), (_RAM, 0x404C), (_PORT, 0xF00)):
            with self.subTest(base=base, offset=offset):
                f, frame, guest = _known(False)
                _flip(guest["after"], base, offset)
                with self.assertRaisesRegex(TraceMismatch, "after: byte|port page bytes"):
                    _audit(f, guest, frame)


@unittest.skipUnless(os.environ.get("W25_ACTUAL") == "1", "requires verified local W25 sandbox")
class ActualTests(unittest.TestCase):
    def test_audits_24_fresh_pairs(self):
        report = actual_inputs()
        wanted = dict(paired_cases=24, guest_runs=48, body_accesses=432, stats_present_cases=12,
                      equality_wrap_cases=6, decorated_cases=12, total_word_wrap_cases=0,
                      stat_word_wrap_cases=12, final_bytes_per_run=0x7000, physical=False)
        self.assertEqual({key: report[key] for key in wanted}, wanted)
        self.assertEqual(json.loads(json.dumps(report)), report)


if __name__ == "__main__":
    unittest.main()
