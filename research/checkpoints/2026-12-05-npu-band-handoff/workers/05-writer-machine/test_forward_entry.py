"""Unittest: literal trace checks plus real full-image trials for both pins."""
from functools import lru_cache
import unittest

from forward_entry import (
    Access, CASES, ContractError, Image, Log, Offer, Request,
    attest, decode_request, load, plan_for, trial,
)


# Independent literal trace for an ordinary band-0 call; no oracle or fixture
# arithmetic is used to populate addresses/values here. Offsets are CODE PCs.
READY0 = tuple(Access(0x84000000 + pc, op, addr, n, v) for pc, op, addr, n, v in (
    (0xF1F0, "r", 0x45000010, 4, 0xE8496355),
    (0xF266, "r", 0x45000018, 4, 0xD3219C07),
    (0xF26C, "r", 0x3E9021EC, 4, 0x46000000),
    (0xF270, "r", 0x3E901F38, 4, 0xA6100000),
    (0xF278, "r", 0x3E903978, 2, 17),
    (0xF286, "w", 0x46400F2B, 1, 0),
    (0xF28C, "r", 0x46000114, 4, 0x80000000),
    (0xF348, "r", 0x3E9021EC, 4, 0x46000000),
    (0xF34E, "r", 0x46000124, 4, 0x80000000),
    (0xF3AE, "w", 0xA61008A4, 4, 0x00210A53),
    (0xF3B6, "w", 0xA61008A0, 4, 0x08230184),
    (0xF3CA, "w", 0xA61008A8, 4, 0x01250008),
    (0xF3DA, "w", 0xA61008B0, 4, 0x93411800),
    (0xF3DE, "w", 0xA61008B4, 4, 0x6C),
    (0xF3E8, "w", 0x46000110, 4, 0x06100880),
    (0xF3EA, "w", 0x46000118, 4, 0),
    (0xF3EE, "w", 0x46000114, 4, 0x40800000),
    (0xF3F0, "r", 0x46000114, 4, 0x40800000),
    (0xF4C8, "r", 0x3E903978, 2, 17),
    (0xF4DE, "w", 0x3E903978, 2, 18),
))


class ModelTests(unittest.TestCase):
    def test_literal_decode_and_oracle(self):
        self.assertEqual(decode_request(0xE8496355, 0xD3219C07), Request(0, 10, 0x125, 0x53, 1))
        self.assertEqual(decode_request(0x56C6D234, 0x041800FF), Request(1, 5, 0x31B, 4, 0))
        self.assertEqual(decode_request(0xFFFFF121, 0xFF00BABE), Request(1, 15, 0x7FF, 0x7F, 1))
        self.assertEqual(plan_for(CASES["ready-0"]).events, READY0)

    def test_reject_wrong_file_bytes_before_emulation(self):
        for role in ("W23_TX7", "W23_PARENT"):
            with self.subTest(role=role), self.assertRaisesRegex(ContractError, "full CODE SHA-256 mismatch"):
                Image(role, b"not full CODE")

    def test_no_ungranted_continuation_in_oracle(self):
        for name, pc, n in (("pending-current", 0x8400F292, 7), ("pending-next", 0x8400F354, 9)):
            p = plan_for(CASES[name])
            self.assertEqual((p.stop, p.pc, p.delays, len(p.events)), (name, pc, (0, 0), n))
            self.assertTrue(all(isinstance(e, Access) for e in p.events))
            self.assertEqual([e.addr for e in p.events if e.op == "w"], [0x46400F2B])


@lru_cache(maxsize=2)
def pinned(role):
    img = load(role)
    attest(img)
    return img


@lru_cache(maxsize=None)
def actual(role, name):
    return trial(pinned(role), CASES[name])  # Each role gets its own image and every trial a fresh Unicorn VM.


class RawImageTests(unittest.TestCase):
    def check_matrix(self, role):
        for name in CASES:
            with self.subTest(image=role, case=name):
                r = actual(role, name)
                mem = [e for e in r.events if isinstance(e, Access)]
                self.assertEqual(r.band_byte, r.where.band)
                if name.startswith("pending-"):
                    current = name == "pending-current"
                    self.assertEqual((r.stop, r.pc, r.last_native),
                                     (name, 0x8400F292 if current else 0x8400F354,
                                      0x8400F28E if current else 0x8400F382))
                    self.assertIsNone(r.a0)
                    self.assertIsNone(r.abi_ok)
                    self.assertEqual(r.delay_stores, (0, 0))
                    self.assertEqual(r.cursors, (17, 39))
                    self.assertEqual((r.slot_words[1], r.next_control),
                                     (0, 0x80000000) if current else (0x80000000, 0))
                    self.assertEqual(len(r.events), 7 if current else 9)
                    self.assertEqual(len(mem), len(r.events))
                    self.assertEqual([(e.addr, e.width) for e in mem if e.op == "w"], [(0x46400F2B, 1)])
                    self.assertEqual(r.work_words, (0xA7A7A7A7,) * 5)
                    continue

                self.assertEqual((r.stop, r.pc, r.last_native, r.ra, r.a0, r.abi_ok),
                                 ("returned", 0x84009EBA, 0x8400F45E, 0x84009EBA, 0, True))
                self.assertEqual(r.slot_words[1:3], (0x40800000, 0))
                self.assertEqual(r.next_control, 0x80000000)
                self.assertEqual(r.cursors[r.band_byte], r.where.next_index)
                self.assertEqual(r.cursors[1 - r.band_byte], (17, 39)[1 - r.band_byte])
                if name == "ready-0":
                    self.assertEqual(r.events, READY0)
                    self.assertEqual(r.args, (0x93411800, 0xA06C, 0x823, 0x45000010, 0x46400F2B))
                    self.assertEqual(r.slot_words, (0x06100880, 0x40800000, 0, 0xBEEF1011))
                if name == "ready-1":
                    self.assertEqual((r.where.band, r.where.ring_base, r.where.slot, r.where.work),
                                     (1, 0x46010000, 0x46010270, 0xE6201380))
                    self.assertEqual(r.slot_words, (0x06201380, 0x40800000, 0, 0xBEEF1027))
                    self.assertEqual(r.work_words, (0x00210504, 0x087F0180, 0x031B0008, 0x9343F800, 0x231))
                if name in ("wrap-0", "wrap-1", "next-0", "both-1"):
                    i = 1 if name in ("wrap-1", "both-1") else 0
                    self.assertEqual((r.where.index, r.where.next_index, r.where.next_slot),
                                     ((511, 1023)[i], 0, (0x46000000, 0x46010000)[i]))
                    self.assertEqual(r.work_words[2], 0x0FFF0008)
                    self.assertEqual(mem[-1], Access((0x8400F520, 0x8400F514)[i], "w",
                                                     (0x3E903978, 0x3E9021F4)[i], 2, 0))
                self.check_waits(name, r, mem)

    def check_waits(self, name, r, mem):
        offers = [e for e in r.events if isinstance(e, Offer)]
        logs = [e for e in r.events if isinstance(e, Log)]
        if name == "current-0":
            reads = [e.pc for e in mem if e.op == "r" and e.addr in (0x45000010, 0x45000018)]
            self.assertEqual(reads, [0x8400F1F0, 0x8400F266] + [0x8400F2CC, 0x8400F2E0] * 2)
            self.assertEqual([e.value for e in mem if e.pc == 0x8400F28C], [0, 0, 0x80000000])
            self.assertEqual([e.value for e in mem if e.pc == 0x8400F2C4], [14, 15])
            self.assertEqual(r.delay_stores, (20000, 0))
            self.assertEqual(offers, [Offer(0x8400F2CC, "current", 0x46000174, 0, 0x80000000)])
            self.assertEqual(logs, [Log(0x8400F476, 0x8400F47A, 0x8401CE74, 23, 7)])
            self.assertEqual([e for e in mem if e.addr == 0x4700000C],
                             [Access(0x8400F474, "r", 0x4700000C, 4, 7)])
        elif name == "next-0":
            self.assertEqual(r.delay_stores, (0, 10000))
            self.assertEqual(offers, [Offer(0x8400F37A, "next", 0x46000004, 0, 0x80000000)])
            self.assertFalse(logs)
            self.assertEqual([e.value for e in mem if e.pc == 0x8400F34E], [0, 0x80000000])
        elif name == "both-1":
            self.assertEqual(r.delay_stores, (10000, 10000))
            self.assertEqual(offers, [Offer(0x8400F2CC, "current", 0x46013FF4, 0, 0x80000000),
                                      Offer(0x8400F37A, "next", 0x46010004, 0, 0x80000000)])
            self.assertEqual(logs, [Log(0x8400F48A, 0x8400F48E, 0x8401CE98, 1023, 31)])
            self.assertEqual([e.value for e in mem if e.pc == 0x8400F304], [0, 0x80000000])
            self.assertEqual([e.value for e in mem if e.pc == 0x8400F380], [0, 0x80000000])
        else:
            self.assertEqual((r.delay_stores, offers, logs, len(mem)), ((0, 0), [], [], 20))

    def test_tx7_pinned_forward(self):
        self.check_matrix("W23_TX7")

    def test_w22_pinned_forward(self):
        self.check_matrix("W23_PARENT")

    def test_independent_receipts_match(self):
        self.assertNotEqual(pinned("W23_TX7").sha, pinned("W23_PARENT").sha)
        for name in CASES:
            with self.subTest(case=name):
                self.assertEqual(actual("W23_TX7", name), actual("W23_PARENT", name))


if __name__ == "__main__":
    unittest.main()