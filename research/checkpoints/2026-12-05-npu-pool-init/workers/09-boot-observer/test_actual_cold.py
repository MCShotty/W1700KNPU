"""Local JSON adapter tests; access to the checkpoints is explicitly opt-in."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from actual_cold import LIMIT, actual_inputs, _loop_digests
import w26_boot as chk


def with_boot(inputs, boot):
    w25, _, pair = inputs
    return w25, json.dumps(boot).encode("utf-8"), pair


class AdapterTests(unittest.TestCase):
    def test_local_inputs_preserve_bytes_and_enforce_budget(self):
        with tempfile.TemporaryDirectory() as td:
            w25, w26 = Path(td) / "w25", Path(td) / "w26"
            w25.mkdir()
            w26.mkdir()
            files = w25 / "BOOT.json", w26 / "BOOT.json", w26 / "PAIR.json"
            values = b'{"w25": 25}\n', b'{"w26": 26}\n', b'{"pair": 26}\n'
            for path, value in zip(files, values):
                path.write_bytes(value)
            inputs = actual_inputs(w25_here=w25, w26_here=w26)
            self.assertEqual(inputs, values)
            with self.assertRaisesRegex(chk.EvidenceError, "W25 BOOT SHA-256"):
                chk.check(*inputs)
            files[2].write_bytes(b" " * (LIMIT + 1))
            with self.assertRaisesRegex(chk.EvidenceError, "byte budget"):
                actual_inputs(w25_here=w25, w26_here=w26)

    def test_relative_store_digest_is_not_ram_or_absolute_address_digest(self):
        ordered = b"\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x01\x00"
        contents = b"\x00\x00\x01\x00"
        self.assertEqual(_loop_digests(2, False), tuple(
            hashlib.sha256(s).hexdigest() for s in (ordered, contents)))


@unittest.skipUnless(os.environ.get("W26_ACTUAL") == "1", "set W26_ACTUAL=1 to check the final local JSONs")
class ActualColdTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = actual_inputs()

    def test_final_cold_pair(self):
        r = chk.check(*self.inputs)
        w25, w26, pair = (json.loads(b) for b in self.inputs)
        base = w25["cohorts"]["child"]
        self.assertEqual(r["pins"]["w25"], base["pre"])
        self.assertEqual(r["pins"]["w26"], w26["cohorts"]["child"]["pre"])
        self.assertEqual(r["pins"]["w26_elf_sha256"], pair["build"]["elf"])
        self.assertNotEqual(r["pins"]["w26_raw_data_sha256"], r["pins"]["w26"]["runtime_data"]["sha256"])
        self.assertEqual(r["inherited"], {k: v for k, v in base.items() if k != "pre"})
        self.assertEqual(r["inherited"]["allocated_id_count"], 2048)
        self.assertEqual(r["inherited"]["descriptor_count"], 8192)
        self.assertEqual(r["inherited"]["site_counts_per_hart"]["0"]["native_acquire"], 7)
        self.assertEqual(r["inherited"]["site_counts_per_hart"]["2"]["gate_core2_startup"], 1)
        self.assertEqual(set(r["harts"]), set(map(str, range(8))))
        self.assertEqual(r["cold_reinit_public_entries"], {"w25": 0, "w26": 0})
        self.assertEqual(r["separate_pre_use_reinit"], "unobserved")
        for h, row in r["harts"].items():
            self.assertEqual(row["reinit"]["comparison"], "covered-zero")
            self.assertEqual(row["reinit"]["w26"]["implementation_calls"], 0)
            if h != "0":
                self.assertEqual(row["boot"]["comparison"], "covered-zero")
                self.assertEqual(row["boot"]["w26"]["getter_calls"], 0)
        boot = r["harts"]["0"]["boot"]
        self.assertEqual(boot["comparison"], "matched")
        for side, c_entries in (("w25", 0), ("w26", 3)):
            row = boot[side]
            self.assertEqual([row[k] for k in ("public_calls", "getter_calls", "implementation_calls",
                                               "table_stores", "c_entries")], [1, 3, 3, 73728, c_entries])
        old, new = (boot[k]["invocations"][0] for k in ("w25", "w26"))
        self.assertEqual((new["entry_pc"], new["continuation"], new["returned"]), (0x84004e76, 0x84000170, 0))
        self.assertIsNone(new["caller_pc"])
        self.assertIsNone(new["return_pc"])
        self.assertEqual([(g["selector"], g["link"]) for g in new["getters"]],
                         [(0x8a, 0x84004eca), (0x12, 0x84004eee), (0x1d, 0x84004f2c)])
        self.assertTrue(all(g["continuation_checked"] and g["result"] is None for g in new["getters"]))
        self.assertEqual([(s["loop"], s["entry"]) for s in new["sources"]],
                         [("small", 0x84059284), ("regular", 0x84059284), ("zero", 0x840592a0)])
        self.assertEqual(new["rejoin_order"], ["small", "regular", "zero"])
        for key, parent_pc, child_pc in (("secondary", 0x84004ed2, 0x8405928c),
                                          ("regular", 0x84004ef6, 0x8405928c),
                                          ("scratch", 0x84004f1e, 0x840592ac)):
            a, b = old["tables"][key], new["tables"][key]
            self.assertEqual((a["store_pcs"], b["store_pcs"]), ([parent_pc], [child_pc]))
            for field in ("ordered", "contents", "rejoin", "halfwords"):
                self.assertEqual(a[field], b[field])
        self.assertEqual(new["wait"], dict(slot=0x3e90469c, reads=2, delays=1,
                                            resident_reads=[[0x84004f0a, False], [0x84004f16, True]]))
        if "sequence" in w26["initializer"]["child"]:
            self.assertEqual(r["sequence_comparison"], "matched")
            self.assertEqual(len(new["sequence"]), 24)
            self.assertEqual(new["fixed_stores"], 15)
            self.assertEqual([e for e in new["sequence"] if e[0] in ("resident", "wait")],
                             [["resident", 0x84004f0a, False], ["wait", 100, 0x84004f16],
                              ["resident", 0x84004f16, True]])
        else:
            self.assertEqual(r["sequence_comparison"], "unobserved")
            self.assertIsNone(new["fixed_stores"])

    def test_changed_checkpoint_or_execution_evidence_is_rejected(self):
        def reject(path, value, error):
            boot = json.loads(self.inputs[1])
            node = boot
            for name in path[:-1]:
                node = node[name]
            node[path[-1]] = value
            with self.subTest(path=path), self.assertRaisesRegex(chk.EvidenceError, error):
                chk.check(*with_boot(self.inputs, boot))

        with self.assertRaisesRegex(chk.EvidenceError, "W26 PAIR SHA-256"):
            chk.check(self.inputs[0], self.inputs[1], self.inputs[2] + b" ")
        reject(("pair",), "0" * 64, "W26 BOOT.pair")
        reject(("observer_writes",), True, "observer_writes")
        reject(("cohorts", "parent", "pre"), chk.decode_json(self.inputs[1])["cohorts"]["child"]["pre"],
               "cohorts.parent.pre")
        reject(("cohorts", "child", "pre", "runtime_data", "bytes"), 1, "cohorts.child.pre")
        reject(("cohorts", "parent", "site_counts_per_hart", "0", "native_release"), 8, "site_counts_per_hart")
        reject(("cohorts", "child", "site_counts_per_hart", "2", "gate_core2_startup"), 0, "site_counts_per_hart")
        for k in ("l2", "descriptor_events", "pop_port_trace"):
            reject(("cohorts", "child", k), "0" * 64, k)
        reject(("cohorts", "child", "terminal_pcs", "2"), 0, "terminal_pcs")
        prefix = ("initializer", "child")
        reject(prefix + ("sources",), [], "sources")
        reject(prefix + ("loops", "regular", "store_pcs"), [0x84004ef6], "loops.regular")
        reject(prefix + ("public", 1), ["static-jal", 0, 0x84000170, 0], "public")
        reject(prefix + ("getters", 0, 0), 0x12, "getters")
        reject(prefix + ("resident_reads", 0, 1), 0, "resident_reads")
        reject(prefix + ("wait_entries",), 0, "wait_entries")
        reject(prefix + ("reinit_public_entries",), 1, "reinit_public_entries")

    def test_missing_sequence_does_not_credit_store_chronology(self):
        doc = json.loads(self.inputs[1])
        for row in doc["initializer"].values():
            row.pop("sequence", None)
        result = chk.check(*with_boot(self.inputs, doc))
        self.assertEqual(result["sequence_comparison"], "unobserved")
        invocation = result["harts"]["0"]["boot"]["w26"]["invocations"][0]
        self.assertIsNone(invocation["sequence"])
        self.assertIsNone(invocation["fixed_stores"])
        doc["initializer"]["child"]["sequence"] = []
        with self.assertRaisesRegex(chk.EvidenceError, "initializer.child.sequence"):
            chk.check(*with_boot(self.inputs, doc))


if __name__ == "__main__":
    unittest.main()
