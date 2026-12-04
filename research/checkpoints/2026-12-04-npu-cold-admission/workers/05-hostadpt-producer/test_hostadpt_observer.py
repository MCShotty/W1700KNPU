"""Well-formed synthetic values only. No device, firmware or native replay needed."""
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

from hostadpt_observer import GATE_ENTRY, WRAPPER_CALL, Observer, jal_ra_target
from hostadpt_report import CACHE, GATE, SOC, analyze, valid_geometry

REQ = dict(base=0x90001040, bytes=256, provenance="synthetic request region")
VALUES = dict(zip(GATE, (0x90010000, 0x90050000, 0x90070000, 0x90073000, 1024, 512)))
ABI = NS(A=tuple(range(31)), PC=32, REGMAP=123)


def add(rows, kind, **data):
    rows.append(dict(seq=len(rows)+1, kind=kind, **data))


def loads(rows, values):
    for a in GATE:
        add(rows, "rv-load", address=a, direction="R", pc=0x84047040, value=values[a])


def writes(rows, values):
    for a in GATE:
        add(rows, "regmap-result", address=a, direction="W", value=values[a], ok=True)


class Joins(unittest.TestCase):
    def test_addresses_geometry_and_missing_request(self):
        self.assertEqual([a-SOC for a in GATE],
                         [0x30d0a0, 0x30d0b0, 0x30d180, 0x30d190, 0x30d0a4, 0x30d0b4])
        self.assertEqual(CACHE[GATE[3]], 0x3e90470c)
        self.assertIs(valid_geometry(VALUES, REQ), True)
        self.assertIsNone(valid_geometry(VALUES, None))
        self.assertIsNone(valid_geometry({}, REQ))
        for a, value in ((GATE[4], 1023), (GATE[3], 0x90072000), (GATE[0], 0x90001000),
                         (GATE[2], 0x91070000)):
            self.assertIs(valid_geometry({**VALUES, a: value}, REQ), False)

    def test_temporal_join_allocation_and_unlinked_backing_write(self):
        rows = []
        loads(rows, VALUES)  # before the owner wrote anything
        add(rows, "dma-call", bytes=0x34000)
        service = rows[-1]["seq"]
        add(rows, "coherent", dma=VALUES[GATE[0]], cpu=0x11000000, bytes=0x34000,
            queue=9, service=service)
        add(rows, "dma-result", service=service, cpu=0x11000000, ok=True)
        writes(rows, VALUES)
        # Incomplete series is not completed by borrowing words from the next one.
        add(rows, "rv-load", address=GATE[0], direction="R", pc=0x84047040, value=VALUES[GATE[0]])
        loads(rows, VALUES)
        add(rows, "backing", address=GATE[3], direction="W", value=VALUES[GATE[3]], service=None)
        loads(rows, VALUES)
        j = analyze(rows, REQ)
        self.assertEqual([s["all_equal"] for s in j["rv_samples"]], [False, True, False])
        self.assertEqual(j["partial_samples"], 1)
        self.assertEqual(j["rv_samples"][0]["reads"][0]["comparison"], "no_prior_host_write")
        self.assertEqual(j["rv_samples"][2]["reads"][3]["comparison"], "later_unjoined_model_write")
        self.assertIsNone(j["rings"][3]["programmed_base_candidate"])
        self.assertEqual(j["boot_pool_base"], 0x90000000)
        self.assertEqual(j["rings"][0]["alias_if_published"], 0x50010000)
        match, = j["rings"][0]["prior_coherent_allocation_candidates"]
        self.assertTrue(match["linked_dma_service_result"] and match["exact_dma_base"])
        self.assertFalse(j["device_origin_irq_observed"])

    def test_missing_and_disagreeing_rv_data(self):
        rows = []
        writes(rows, VALUES)
        self.assertEqual(analyze(rows)["rv_samples"], [])
        loads(rows, {**VALUES, GATE[3]: 0x90074000})
        j = analyze(rows, REQ)
        self.assertFalse(j["any_complete_rv_agreement"])
        self.assertEqual(j["rv_samples"][0]["reads"][3]["comparison"], "different")

    def test_selected_and_native_jal_targets(self):
        def word(to):
            d = (to - WRAPPER_CALL) & 0x1fffff
            return ((d>>20)<<31 | ((d>>1)&1023)<<21 | ((d>>11)&1)<<20 |
                    ((d>>12)&255)<<12 | 0xef)
        self.assertEqual(jal_ra_target(WRAPPER_CALL, word(GATE_ENTRY)), GATE_ENTRY)
        self.assertEqual(jal_ra_target(WRAPPER_CALL, word(0x8400f832)), 0x8400f832)
        self.assertEqual(jal_ra_target(WRAPPER_CALL, word(0x8400d1a0)), 0x8400d1a0)
        self.assertIsNone(jal_ra_target(WRAPPER_CALL, 0x13))


class Tap(unittest.TestCase):
    def test_passthrough_rebind_and_frontier(self):
        # A Python dictionary is only a test double for the existing callback.
        # There is no API in this fake CPU for memory accesses or execution.
        class CPU:
            def reg_read(self, r):
                return {ABI.PC: 0x1230000, 30: 0x1240010, 0: 0}.get(r, 0)

        class Model:
            def __init__(self):
                self.calls = []
                self.contents = {SOC+0x30d034: 4}

            def get32(self, a):
                self.calls.append(("R", a))
                return self.contents[a]

            def put32(self, a, v):
                self.calls.append(("W", a, v))
                self.contents[a] = v

        mem = Model()
        wire = NS(pos=0, peer=NS(h=mem))
        h = NS(u=CPU(), where=lambda a: "selected_provider+0x10", sym={})
        a = GATE[0]
        mask_addr = SOC+0x30d034
        bit = 1<<16

        def original(name, args):
            if args[0] != ABI.REGMAP:
                return False
            if name == "regmap_write":
                mem.put32(SOC+args[1], args[2])
            if name == "regmap_read":
                mem.get32(SOC+args[1])
            return True

        w = NS(external=original)

        class Start:
            def __init__(self):
                self.h, self.w, self.wire = h, w, wire
                self.orig_external = w.external
                w.external = self.external

            def external(self, name, args):
                if name == "regmap_update_bits_base":
                    v = mem.get32(mask_addr)
                    mem.put32(mask_addr, (v & ~args[2]) | args[3])
                    return True
                return self.orig_external(name, args)

            def call(self, stage):
                self.asserts()
                wire.pos = 339
                return 0

            def asserts(self):
                w.external("regmap_update_bits_base", (ABI.REGMAP, 0x30d034, bit, bit, 0, 0, 0))
                w.external("regmap_read", (ABI.REGMAP, a-SOC, 0x1200000))

            def run(self):
                return self.call("hardware")

        with patch.dict(sys.modules, {"unicorn": NS(UC_HOOK_CODE=1, UC_HOOK_MEM_WRITE=2)}):
            with Observer(h, w, wire, ABI) as tap:
                self.assertIs(w.external("regmap_write", (ABI.REGMAP, a-SOC, VALUES[a])), True)
                self.assertIs(w.external("regmap_write", (0, a-SOC, VALUES[a])), False)
                wire.pos = 301
                self.assertEqual(tap.run_start(Start()), 0)
        self.assertEqual(mem.calls, [("W", a, VALUES[a]), ("R", mask_addr), ("W", mask_addr, bit|4), ("R", a)])
        trace = tap.result()
        out = [e for e in trace["events"] if e["kind"] == "regmap-result"]
        self.assertEqual([(e["direction"], e["value"]) for e in out],
                         [("W", VALUES[a]), ("RMW", bit|4), ("R", VALUES[a])])
        self.assertEqual(out[1]["mask"], bit)
        self.assertEqual(out[1]["phase"], "hardware")
        self.assertEqual(out[1]["offset"], 0x30d034)
        self.assertTrue(trace["joins"]["reached_301_then_339"])
        self.assertFalse(trace["joins"]["all_six_host_values"])
        self.assertNotIn("get32", mem.__dict__)  # restored descriptor lookup
        self.assertNotIn("put32", mem.__dict__)


if __name__ == "__main__":
    unittest.main()
