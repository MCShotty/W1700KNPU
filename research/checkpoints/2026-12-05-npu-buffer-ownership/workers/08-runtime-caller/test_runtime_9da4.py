import os
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
import unittest

import runtime_9da4 as h


class DecoderTests(unittest.TestCase):
    def test_instruction_formats(self):
        # Manufactured instruction words, not slices of any CODE image.
        self.assertEqual(h.decode(0x2004, pack("<I", 0xFFDFF2EF)), (4, "jal", 5, 0x2000))
        self.assertEqual(h.decode(0x2004, pack("<I", 0xFE62DEE3)), (4, "bge", 5, 6, 0x2000))
        self.assertEqual(h.decode(0x2004, pack("<H", 0x9502)), (2, "c.jalr", 10))
        self.assertEqual(h.decode(0x2004, pack("<H", 0xC009)), (2, "c.beqz", 8, 0x2006))
        self.assertEqual(h.decode(0x2004, pack("<H", 0x537D)), (2, "c.li", 6, -1))
        with self.assertRaises(h.TraceError):
            h.decode(0x2004, pack("<H", 0x9002))  # c.ebreak is not c.jalr

    def test_file_pin_fail_closed(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "not-firmware"
            p.write_bytes(b"not a pinned CODE image")
            for role in h.CODE_SHA:
                with self.subTest(role=role), self.assertRaisesRegex(h.TraceError, "SHA-256 mismatch"):
                    h.Image.load(role, p)
        with self.assertRaises(h.TraceError):
            h.Case(2, True)
        with self.assertRaises(h.TraceError):
            h.Case(0, False, stop_at_pop_return=True)


def next_pc(t, pc):
    return t["pcs"][t["pcs"].index(pc) + 1]


class NativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.images = [h.Image.load(role, os.environ[role]) for role in h.CODE_SHA if os.environ.get(role)]
        if not cls.images:
            raise unittest.SkipTest("Set W22_TX7, W22_PARENT or W22_RETAIL to an exact local raw CODE file")

    def test_links_and_w20_distinction(self):
        for img in self.images:
            with self.subTest(role=img.role):
                d = h.inspect(img)
                self.assertEqual(d["runtime_entry"], 0x84009DA4)
                self.assertEqual(d["calls"]["pop"], (0x84009E74, 0x84004C16, 0x84009E78))
                self.assertEqual(d["native_startup"], (0x84009FC8, 0x8400A0E0, 0x84004C16, 0x8400A0E4))
                if img.role == "W22_PARENT":
                    self.assertEqual(d["w20_source_startup"], {"setup": 0x84055BF2, "incoming_s2": 0x84005000,
                                                              "call": (0x84055C32, 0x84004C16, 0x84055C34)})
                else:
                    self.assertIsNone(d["w20_source_startup"])

    def check_selection(self, t, ring, owned):
        idx = (7, 1023)[ring]
        base = (0xA5812000, 0xA581A000)[ring]
        desc = base + 32 * idx
        self.assertEqual(t["desc"], desc)
        self.assertEqual(t["pcs"][0], 0x84009DA4)
        self.assertNotIn(0x84009FC8, t["pcs"])
        self.assertNotIn(0x84055C32, t["pcs"])
        self.assertEqual(t["mem"][:3], [
            (0x84009DB2, "r", 0x3E90177C + 4 * ring, 4, idx),
            (0x84009DE8, "r", 0x3E901F28 + 4 * ring, 4, base),
            (0x84009E2E, "r", desc + 4, 4, 0x80000040 if owned else 0x800),
        ])
        self.assertEqual(next_pc(t, 0x84009E32), 0x84009E36 if owned else 0x84009FA4)

    def test_no_descriptor(self):
        for img in self.images:
            for r in (0, 1):
                with self.subTest(role=img.role, ring=r):
                    t = h.run(img, h.Case(r, False))
                    self.check_selection(t, r, False)
                    self.assertEqual(t["branches"], {"descriptor": "no-descriptor", "id_ring": "not-reached",
                                                     "pop_result": "not-reached"})
                    self.assertEqual((t["stop"], t["pcs"][-1], t["pc"], t["a0"]), ("returned", 0x84009F12, h.END, 0))
                    self.assertEqual((t["calls"], t["csr"], t["pop"]), ([], [], None))
                    self.assertEqual(t["mem"][3:], [(0x84009FAC, "r", 0x3E904640, 4, 0),
                                                   (0x84009EF4, "w", 0x3E90177C + 4 * r, 4, (7, 1023)[r])])
                    self.assertEqual(t["after"]["cursors"], (7, 1023))
                    self.assertEqual(t["after"]["doorbells"], (6, 1022))

    def check_pop(self, t, c):
        r = c.ring
        self.check_selection(t, r, True)
        self.assertEqual(next_pc(t, 0x84009E40), 0x84009E56 if r else 0x84009E44)
        if not r:
            self.assertEqual(next_pc(t, 0x84009E4C), 0x84009E56)
        ptr, obj = (0x3E901F04, 0x3E901F18)[r], (0x3E903000, 0x3E903200)[r]
        old_id = (0x407, 0xBFF)[r]
        self.assertEqual(t["mem"][3:8], [
            (0x84009E56, "r", ptr, 4, obj),
            (0x84009E60, "r", obj + 0x104, 4, 0),
            (0x84009E66, "w", obj + 0x104, 4, 1),
            (0x84009E6A, "r", 0x3E902AB8, 4, 0x93000000),
            (0x84009E6E, "r", t["desc"] + 8, 4, 0x93000000 + 0x800 * old_id),
        ])
        first = t["calls"][0]
        self.assertEqual((first["name"], first["site"], first["target"], first["ra"]),
                         ("pop", 0x84009E74, 0x84004C16, 0x84009E78))
        self.assertEqual(next_pc(t, 0x84009E74), 0x84004C16)
        ret_pc = 0x84004CCA if c.empty else 0x84004CB2
        ticket = (0x123, 0x19F)[r]
        self.assertEqual(t["pop"], {"from": ret_pc, "pc": 0x84009E78, "ra": 0x84009E78,
                                    "a0": 0xFFFFFFFF if c.empty else ticket, "a2": c.hart << 8, "sp": h.SP - 0x70})
        self.assertEqual(next_pc(t, ret_pc), 0x84009E78)
        self.assertEqual(t["branches"]["id_ring"], "empty" if c.empty else "ticket")
        self.assertEqual(t["after"]["id_head"], (3, 127)[r] if c.empty else (4, 0)[r])
        self.assertEqual(t["after"]["id_count"], 0 if c.empty else 1)
        tab_reads = [e for e in t["mem"] if h.TAB <= e[2] < h.TAB + 0x1000]
        self.assertEqual(tab_reads, [] if c.empty else [(0x84004C9A, "r", h.TAB + 2 * (3, 127)[r], 2, ticket)])
        slot = (0x0C, 0x7C)[r]
        self.assertEqual(t["csr"], [(0x84004C16, 0xF14, c.hart)])
        self.assertEqual([e for e in t["mem"] if h.PORT <= e[2] < h.PORT + 0x1000], [
            (0x84004C40, "w", 0x1EC03180 | slot, 4, (c.hart << 8) | 0x40),
            (0x84004C44, "r", 0x1EC03000 | slot, 4, c.readback),
            (0x84004CC6 if c.empty else 0x84004CB0, "w", 0x1EC03200 | slot, 4, c.hart << 8),
        ])
        self.assertEqual(next_pc(t, 0x84004C44), 0x84004C46)  # the modeled storage read completed

    def test_pop_return_precedes_comparison(self):
        for img in self.images:
            for r in (0, 1):
                for empty in (False, True):
                    with self.subTest(role=img.role, ring=r, empty=empty):
                        c = h.Case(r, True, empty=empty, stop_at_pop_return=True, hart=0 if r == 0 else 7, readback=0)
                        t = h.run(img, c)
                        self.check_pop(t, c)
                        self.assertEqual((t["stop"], t["pc"], t["pcs"][-1]), ("pop-return", 0x84009E78, 0x84009E78))
                        self.assertEqual(t["branches"]["pop_result"], "not-reached")
                        self.assertEqual([b["name"] for b in t["calls"]], ["pop"])
                        self.assertEqual(t["after"]["desc_words"], (0x80000040, 0x93000000 + (0x407, 0xBFF)[r] * 0x800))
                        self.assertEqual(t["after"]["cursors"], (7, 1023))
                        self.assertEqual(t["after"]["doorbells"], (6, 1022))
                        self.assertEqual(t["after"]["failed"], 0)
                        self.assertEqual(t["after"]["stats"][2], (0, int(not empty), int(empty)))

    def test_owned_replacement_stops_at_real_transfer_entry(self):
        for img in self.images:
            for r in (0, 1):
                with self.subTest(role=img.role, ring=r):
                    c = h.Case(r, True)
                    t = h.run(img, c)
                    self.check_pop(t, c)
                    self.assertEqual(next_pc(t, 0x84009E7A), 0x84009E7E)
                    self.assertEqual(t["branches"]["pop_result"], "non-sentinel")
                    self.assertEqual([b["name"] for b in t["calls"]], ["pop", "transfer"])
                    self.assertEqual((t["stop"], t["pc"], t["pcs"][-2:]),
                                     ("transfer-entry", 0x8400F1EA, [0x84009EB6, 0x8400F1EA]))
                    old_id = (0x407, 0xBFF)[r]
                    self.assertEqual(t["calls"][-1], {"name": "transfer", "site": 0x84009EB6, "target": 0x8400F1EA,
                                                      "ra": 0x84009EBA, "sp": h.SP - 0x70,
                                                      "args": (0x93000000 + 0x800 * old_id, 64, old_id,
                                                               t["desc"] + 0x10, h.SP - 0x70 + 0x2B)})
                    replacement = 0x93000000 + 0x800 * (0x123, 0x19F)[r]
                    self.assertEqual(t["mem"][-3:], [(0x84009E80, "r", 0x3E902AB8, 4, 0x93000000),
                                                    (0x84009E9E, "w", t["desc"] + 8, 4, replacement),
                                                    (0x84009EAA, "w", t["desc"] + 4, 4, 0x800)])
                    self.assertEqual(t["after"]["desc_words"], (0x800, replacement))
                    self.assertEqual(t["after"]["doorbells"], (6, 1022))
                    self.assertEqual(t["after"]["cursors"], (7, 1023))

    def test_empty_continues_without_helper_and_wraps_second_ring(self):
        for img in self.images:
            for r in (0, 1):
                with self.subTest(role=img.role, ring=r):
                    c = h.Case(r, True, empty=True)
                    t = h.run(img, c)
                    self.check_pop(t, c)
                    self.assertEqual(next_pc(t, 0x84009E7A), 0x84009F18)
                    self.assertEqual(next_pc(t, 0x84009F92), 0x84009EE6)
                    self.assertEqual(t["branches"]["pop_result"], "minus-one")
                    self.assertEqual((t["stop"], t["pc"], t["a0"]), ("returned", h.END, 1))
                    self.assertEqual([b["name"] for b in t["calls"]], ["pop"])
                    self.assertEqual(t["after"]["desc_words"], (0x800, 0x93000000 + (0x407, 0xBFF)[r] * 0x800))
                    self.assertEqual(t["mem"][-3:], [(0x84009F3E, "w", t["desc"] + 4, 4, 0x800),
                                                    ((0x84009FC2, 0x84009F8C)[r], "w", 0x1FB50908 + 16 * r, 4, (7, 1023)[r]),
                                                    (0x84009EF4, "w", 0x3E90177C + 4 * r, 4, (8, 0)[r])])
                    self.assertEqual(t["after"]["cursors"], ((8, 1023), (7, 0))[r])
                    self.assertEqual(t["after"]["doorbells"], ((7, 1022), (6, 1023))[r])
                    self.assertEqual(t["after"]["stats"][r], (1, 0, 1))
                    self.assertEqual(t["after"]["stats"][1 - r], (0, 0, 0))
                    self.assertEqual(t["after"]["stats"][2], (0, 0, 1))
                    self.assertEqual((t["after"]["failed"], t["after"]["filled"]), (1, 0))

    def test_no_descriptor_diagnostic_is_only_a_boundary(self):
        for img in self.images:
            with self.subTest(role=img.role):
                t = h.run(img, h.Case(0, False, diagnostic=True))
                self.check_selection(t, 0, False)
                self.assertEqual((t["stop"], t["pc"], t["pcs"][-2:]),
                                 ("diagnostic-entry", 0x8400BAD6, [0x84009FB8, 0x8400BAD6]))
                self.assertEqual([b["name"] for b in t["calls"]], ["diagnostic"])
                self.assertEqual(t["calls"][0]["ra"], 0x84009FBC)
                self.assertEqual(t["calls"][0]["args"][0], 0x96)
                self.assertEqual(t["mem"][3:], [(0x84009FAC, "r", 0x3E904640, 4, 1)])


if __name__ == "__main__":
    unittest.main()
