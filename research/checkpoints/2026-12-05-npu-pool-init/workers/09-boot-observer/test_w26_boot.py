"""Synthetic trace records only: no emulation, guest, binaries, or network."""
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import w26_boot as chk

GP, SP = 0x3e902000, 0x84140000
SECONDARY, REGULAR, SCRATCH, THIRD = 0x3e940000, 0x3e950000, 0x3e960000, 0x3e970000


def fixture_layout():
    pre = chk.w25_pre()
    pre["code"]["sha256"] = "9" * 64  # a synthetic publication pin, not a W26 image claim
    loops = {}
    for i, phase in enumerate(("secondary", "regular", "scratch", "reinit")):
        adapter = 0x84059000 + i * 0x40
        body = 0x84059400 + (0 if phase == "reinit" else i) * 0x40
        loops[phase] = dict(adapter=[adapter, adapter + 0x40], body=[body, body + 0x40])
    return dict(schema="w26-pool-layout/v1", pre=pre, loops=loops)


def blank(pre):
    return dict(schema="w26-pool-capture/v1", scope=chk.SCOPE, policy=dict(chk.POLICY),
                fixture="synthetic-cold-pair", pre=copy.deepcopy(pre),
                inherited=chk.inherited_reference(),
                harts={str(h): {"boot": None, "reinit": None} for h in range(8)})


def w(pc, address, value, width=4):
    return ["w", pc, address, width, value]


def helper(site, target, insn_bytes, a0, result, observed_ret_pc, sp=SP-16):
    return [["call", site, target, site + insn_bytes, sp, a0],
            ["ret", observed_ret_pc, site + insn_bytes, sp, result]]


def loop_events(phase, base, layout):
    # Fixture generator deliberately does not use the checker's PHASES or STORE.
    site, branch, join, count = {
        "secondary": (0x84004ed2, 0x84004eda, 0x84004ede, 16384),
        "regular": (0x84004ef6, 0x84004efe, 0x84004f02, 28672),
        "scratch": (0x84004f1e, 0x84004f24, 0x84004f28, 28672),
        "reinit": (0x84004e42, 0x84004e4a, 0x84004e4e, 16384),
    }[phase]
    if layout is not None:
        adapter, body = layout[phase]["adapter"][0], layout[phase]["body"][0]
        yield ["jump", site, adapter]
        yield ["call", adapter + 4, body, adapter + 8, SP - 32, base]
    values = range(count) if phase != "scratch" else (0,) * count
    for i, value in enumerate(values):
        pc = site if layout is None else body + (4 if i % 2 == 0 else 12)
        yield w(pc, base + i*2, value, 2)
    if layout is not None:
        yield ["ret", body + 16, adapter + 8, SP - 32, base + count*2]
    yield ["jump", branch if layout is None else adapter + 24, join]
    memory = b"".join(value.to_bytes(2, "little") for value in values)
    yield ["ram", join, base, len(memory), hashlib.sha256(memory).hexdigest()]


def synthetic_boot(layout=None, wait_values=(0, SCRATCH)):
    rows = [["call", 0x84000200, 0x84004e76, 0x84000204, SP, 0]]
    rows += [w(p, a, v) for p, a, v in (
        (0x84004e7c, 0x3e901b9c, 28), (0x84004e84, 0x3e901ba0, 0),
        (0x84004e8e, 0x3e901ba8, 29), (0x84004e96, 0x3e901bac, 0),
        (0x84004ea0, 0x3e901bb8, 19), (0x84004ea8, 0x3e901bbc, 0),
        (0x84004eb8, 0x3e901bc4, 20), (0x84004ec2, 0x3e901bc8, 0))]
    rows += helper(0x84004ec8, 0x84005200, 2, 138, SECONDARY, 0x84005260)
    rows += [w(0x84004eca, GP + 0x7e0, SECONDARY)]
    rows.extend(loop_events("secondary", SECONDARY, layout))
    rows += [w(0x84004ee4, 0x3e901ba4, 0, 2), w(0x84004ee8, GP + 0x7d8, 0, 2)]
    rows += helper(0x84004eec, 0x84005200, 2, 18, REGULAR, 0x84005260)
    rows += [w(0x84004eee, GP + 0x7dc, REGULAR)]
    rows.extend(loop_events("regular", REGULAR, layout))
    if wait_values is None:
        rows += [["wait-unobserved"]]
    else:
        for i, pointer in enumerate(wait_values):
            rows += [["r", 0x84004f16 if i else 0x84004f0a, 0x3e90469c, 4, pointer]]
            if pointer == 0:
                rows += helper(0x84004f12, 0x8400420a, 4, 100, 0, 0x84004242)
    rows.extend(loop_events("scratch", SCRATCH, layout))
    rows += helper(0x84004f2a, 0x84005200, 2, 29, THIRD, 0x84005260)
    rows += [w(0x84004f34, 0x3e901bc0, THIRD), w(0x84004f3c, 0x3e901bb4, 0, 2),
             w(0x84004f40, GP + 0x7ec, 0, 2), ["ret", 0x84004f48, 0x84000204, SP, 0]]
    return dict(gp=GP, events=rows)


def synthetic_reinit(layout=None):
    # Addresses not given for the reinit helpers' call/return sites are mock witnesses.
    rows = [["call", 0x84000240, 0x84004e1c, 0x84000244, SP, 0]]
    rows += helper(0x84004e28, 0x840064b4, 4, 1, 0, 0x840064c8)
    rows += helper(0x84004e34, 0x840064b4, 4, 2, 0, 0x840064c8)
    rows += [["slot", GP + 0x7e0, 4, SECONDARY]]
    rows.extend(loop_events("reinit", SECONDARY, layout))
    rows += [w(0x84004e50, GP + 0x7d8, 0, 2), w(0x84004e54, 0x3e901ba4, 0, 2)]
    rows += helper(0x84004e60, 0x8400651c, 4, 1, 0, 0x8400653a)
    rows += [["tail", 0x84004e72, 0x8400651c, 0x84000244, SP, 2],
             ["ret", 0x8400653a, 0x84000244, SP, 0]]
    return dict(gp=GP, events=rows)


def channel(doc, hart, name, value):
    return dict(doc, harts=dict(doc["harts"], **{hart: dict(doc["harts"][hart], **{name: value})}))


def events(doc, hart="2", name="boot"):
    return doc["harts"][hart][name][0]["events"]


def edit(doc, start, stop, replacement, hart="2", name="boot"):
    rows = events(doc, hart, name)[:]
    rows[start:stop] = replacement
    return channel(doc, hart, name, [dict(gp=GP, events=rows)])


def find(rows, tag, pc):
    return next(i for i, row in enumerate(rows) if len(row) > 1 and row[:2] == [tag, pc])


class ColdEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.layout = fixture_layout()
        cls.left = blank(chk.w25_pre())
        cls.right = blank(cls.layout["pre"])
        cls.left["harts"]["2"]["boot"] = [synthetic_boot()]
        cls.right["harts"]["2"]["boot"] = [synthetic_boot(cls.layout["loops"])]
        cls.left["harts"]["0"]["reinit"] = [synthetic_reinit()]
        cls.right["harts"]["0"]["reinit"] = [synthetic_reinit(cls.layout["loops"])]

    def test_dynamic_match_with_new_body_pcs_and_native_late_wait(self):
        report = chk.check(self.left, self.right, self.layout)
        harts = report["harts"]
        self.assertEqual(set(harts), set(map(str, range(8))))
        r = harts["2"]["boot"]
        self.assertEqual(r["comparison"], "matched")
        self.assertEqual(r["wait_comparison"], ["matched"])
        a, b = (r[k]["invocations"][0] for k in ("w25", "w26"))
        self.assertEqual(r["w26"]["implementation_calls"], 3)
        self.assertEqual(r["w26"]["table_stores"], 73728)
        self.assertEqual(b["caller_pc"], 0x84000200)
        self.assertEqual(b["returned"], 0)
        self.assertEqual([g["selector"] for g in b["getters"]], [0x8a, 0x12, 0x1d])
        self.assertEqual([g["result"] for g in b["getters"]], [SECONDARY, REGULAR, THIRD])
        self.assertEqual(b["wait"], dict(reads=2, delays=1, values=[0, SCRATCH]))
        self.assertEqual(a["scope_sha256"], b["scope_sha256"])
        for phase in ("secondary", "regular", "scratch"):
            x, y = a["tables"][phase], b["tables"][phase]
            self.assertNotEqual(x["first_store_pc"], y["first_store_pc"])
            self.assertEqual(x["ordered_sha256"], y["ordered_sha256"])
            self.assertEqual(x["rejoin_pc"], y["rejoin_pc"])
        self.assertEqual(b["tables"]["scratch"]["ram_sha256"], hashlib.sha256(bytes(0xe000)).hexdigest())
        reinit = harts["0"]["reinit"]
        self.assertEqual(reinit["comparison"], "matched")
        self.assertEqual(reinit["w26"]["getter_calls"], 0)
        self.assertEqual(reinit["w26"]["table_stores"], 0x4000)
        self.assertEqual(list(reinit["w26"]["invocations"][0]["tables"]), ["reinit"])
        self.assertEqual(harts["0"]["boot"]["comparison"], "unobserved")

    def test_zero_not_unobserved(self):
        a, b = blank(chk.w25_pre()), blank(self.layout["pre"])
        a["harts"]["0"]["boot"] = b["harts"]["0"]["boot"] = []
        b["harts"]["1"]["boot"] = []
        harts = chk.check(a, b, self.layout)["harts"]
        self.assertEqual(harts["0"]["boot"]["comparison"], "covered-zero")
        self.assertEqual(harts["0"]["boot"]["w25"]["getter_calls"], 0)
        self.assertEqual(harts["0"]["boot"]["w26"]["invocations"], [])
        self.assertEqual(harts["1"]["boot"]["comparison"], "unobserved")
        self.assertIsNone(harts["1"]["boot"]["w25"])
        self.assertEqual(harts["1"]["boot"]["w26"]["public_calls"], 0)

    def test_measured_nonzero_first_load_is_not_unknown_wait(self):
        a = channel(self.left, "2", "boot", [synthetic_boot(wait_values=None)])
        b = channel(self.right, "2", "boot", [synthetic_boot(self.layout["loops"], (SCRATCH,))])
        r = chk.check(a, b, self.layout)["harts"]["2"]["boot"]
        self.assertEqual(r["wait_comparison"], ["unobserved"])
        self.assertIsNone(r["w25"]["invocations"][0]["wait"])
        self.assertEqual(r["w26"]["invocations"][0]["wait"], dict(reads=1, delays=0, values=[SCRATCH]))
        with self.assertRaisesRegex(chk.EvidenceError, "different observed wait"):
            chk.check(self.left, b, self.layout)

    def test_static_jal_link_cannot_credit_return(self):
        i = find(events(self.right), "call", 0x84004ec8) + 1
        for row, error in (([], "expected ret observation"),
                           ([["static-jal", 0x84004ec8, 0x84004eca]], "expected ret observation"),
                           ([["ret", 0x84004ec8, 0x84004eca, SP-16, SECONDARY]], "no valid retired return")):
            with self.subTest(row=row), self.assertRaisesRegex(chk.EvidenceError, error):
                chk.check(self.left, edit(self.right, i, i+1, row), self.layout)

    def test_layout_and_byte_hit_cannot_credit_linked_execution(self):
        rows = events(self.right)
        i = find(rows, "jump", 0x84004ed2) + 1
        body = self.layout["loops"]["secondary"]["body"][0]
        b = edit(self.right, i, i+1, [["bytes", body, "13"]])
        with self.assertRaisesRegex(chk.EvidenceError, "expected call observation"):
            chk.check(self.left, b, self.layout)
        b = edit(self.right, i+1, i+2, [w(0x84004ed2, SECONDARY, 0, 2)])
        with self.assertRaisesRegex(chk.EvidenceError, "body provenance"):
            chk.check(self.left, b, self.layout)
        return_i = find(rows, "ret", body + 16)
        with self.assertRaisesRegex(chk.EvidenceError, "expected ret observation"):
            chk.check(self.left, edit(self.right, return_i, return_i+1, []), self.layout)

    def test_store_order_width_and_sample_are_checked_independently(self):
        rows = events(self.right)
        i = find(rows, "jump", 0x84004ed2) + 2
        first, second = rows[i:i+2]
        for changed, regex in (([second, first], "ordered halfword"),
                               ([first[:3] + [4, 0], second], "ordered halfword"),
                               ([first[:4] + [1], second], "ordered halfword")):
            with self.subTest(changed=changed), self.assertRaisesRegex(chk.EvidenceError, regex):
                chk.check(self.left, edit(self.right, i, i+2, changed), self.layout)
        j = find(rows, "ram", 0x84004ede)
        bad = rows[j][:-1] + ["0" * 64]
        with self.assertRaisesRegex(chk.EvidenceError, "scoped RAM digest"):
            chk.check(self.left, edit(self.right, j, j+1, [bad]), self.layout)

    def test_wait_needs_returned_delay_and_final_loaded_pointer(self):
        rows = events(self.right)
        i = find(rows, "call", 0x84004f12) + 1
        with self.assertRaisesRegex(chk.EvidenceError, "expected ret observation"):
            chk.check(self.left, edit(self.right, i, i+1, []), self.layout)
        j = find(rows, "r", 0x84004f16)
        wrong_ptr = rows[j][:-1] + [SCRATCH+2]
        with self.assertRaisesRegex(chk.EvidenceError, "ordered halfword"):
            chk.check(self.left, edit(self.right, j, j+1, [wrong_ptr]), self.layout)

    def test_only_loop_pcs_can_differ(self):
        i = find(events(self.right), "call", 0x84004eec) + 1
        row = events(self.right)[i][:]
        row[1] += 2  # another valid code PC, but outside a replaceable loop
        with self.assertRaisesRegex(chk.EvidenceError, "different scoped execution/effects"):
            chk.check(self.left, edit(self.right, i, i+1, [row]), self.layout)

    def test_no_cross_hart_or_reinit_substitution(self):
        moved = channel(channel(self.right, "2", "boot", []),
                        "3", "boot", self.right["harts"]["2"]["boot"])
        with self.assertRaisesRegex(chk.EvidenceError, r"hart2.boot: different observed public call counts"):
            chk.check(self.left, moved, self.layout)
        j = find(events(self.right, "0", "reinit"), "w", 0x84004e50)
        with self.assertRaisesRegex(chk.EvidenceError, "cursor store"):
            chk.check(self.left, edit(self.right, j, j+1, [w(0x84004e50, GP+0x7ec, 0, 2)],
                                      "0", "reinit"), self.layout)

    def test_inherited_match_is_anchored_even_when_both_records_regress(self):
        for field, changed in (("allocated_id_count", 0x7000), ("pop_port_trace", "1" * 64),
                               ("descriptor_count", 8193), ("descriptor_events", "1" * 64),
                               ("l2", "1" * 64), ("terminal_pcs", {"0": 0}),
                               ("parked_samples", [dict(admission=1, parked=[1]*8)] * 5)):
            a, b = blank(chk.w25_pre()), blank(self.layout["pre"])
            for doc in (a, b):
                doc["inherited"][field] = changed
            with self.subTest(field=field), self.assertRaisesRegex(chk.EvidenceError, "inherited\\." + field):
                chk.check(a, b, self.layout)

    def test_pins_policy_and_budget(self):
        a, b = blank(chk.w25_pre()), blank(self.layout["pre"])
        wrong = dict(a, pre=self.layout["pre"])
        with self.assertRaisesRegex(chk.EvidenceError, "do not match their pins"):
            chk.check(wrong, b, self.layout)
        b["policy"]["forced_ready"] = True
        with self.assertRaisesRegex(chk.EvidenceError, "unsafe passive-fixture"):
            chk.check(a, b, self.layout)
        b["policy"]["forced_ready"] = False
        a["harts"]["0"]["boot"] = [dict(gp=GP, events=[None] * (chk.MAX_INVOCATION_ROWS+1))]
        with self.assertRaisesRegex(chk.EvidenceError, "oversized events"):
            chk.check(a, b, self.layout)

    def test_cli_regular_json_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / n for n in ("w25.json", "w26.json", "layout.json")]
            docs = [blank(chk.w25_pre()), blank(self.layout["pre"]), self.layout]
            for path, doc in zip(paths, docs):
                path.write_text(json.dumps(doc), encoding="utf-8")
            argv = [x for option, path in zip(("--w25", "--w26", "--layout"), paths)
                    for x in (option, str(path))]
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(chk.main(argv), 0)
            self.assertEqual(json.loads(out.getvalue())["inherited"], "matched-s3-w25-child")
            paths[0].write_text('{"pre": 0, "pre": 1}', encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(chk.main(argv), 1)
            self.assertIn("duplicate JSON key", err.getvalue())
            with self.assertRaisesRegex(chk.EvidenceError, "byte budget"):
                chk.load_json(paths[0], limit=4)


if __name__ == "__main__":
    unittest.main()
