"""Synthetic evidence only: these numeric words are fixture samples, not a binary."""

from copy import deepcopy
import hashlib
import json
from typing import Any
import unittest

from abi_history import Summary, VerificationError, verify

Doc = dict[str, Any]
OUTER, SOURCE, POP, FORWARD, PUBLISHER = 0x84009DA4, 0x84058800, 0x84004C16, 0x84057400, 0x84057200
CALLER = 0x8405A100  # invented for this fixture; not a claimed original call site
REGS = ("sp", "gp", "tp", *(f"s{i}" for i in range(12)))


def _jal(pc: int, target: int) -> Doc:
    imm = (target - pc) & 0x1FFFFF
    word = ((imm & 0x100000) << 11) | ((imm & 0x7FE) << 20)
    word |= ((imm & 0x800) << 9) | (imm & 0xFF000) | 0xEF
    return {"pc": pc, "size": 4, "word": word, "rs1_value": None}


def _at(pc: int, ra: int, sp: int) -> Doc:
    saved = {r: 100 + i for i, r in enumerate(REGS)}
    saved.update(sp=sp, s0=sp + 16)
    return {"pc": pc, "ra": ra, "saved": saved}


def _call(call_id: int, role: str, target: int, edge: Doc, sp: int, args: list[int],
          band: Doc | None = None) -> Doc:
    return {"kind": "call", "id": call_id, "role": role, "transfer": edge,
            "at": _at(target, edge["pc"] + edge["size"], sp), "args": args, "band": band}


def _ret(call: Doc, pc: int, a0: int, *, compressed: bool = False,
         band: Doc | None = None) -> Doc:
    link = call["at"]["ra"]
    edge = {"pc": pc, "size": 2 if compressed else 4,
            "word": 0x8082 if compressed else 0x8067, "rs1_value": link}
    return {"kind": "return", "id": call["id"], "role": call["role"], "transfer": edge,
            "at": _at(link, link, call["at"]["saved"]["sp"]), "a0": a0, "band": band}


def renumber(trace: Doc) -> None:
    for i, row in enumerate(trace["events"]):
        row["seq"] = i


def fixture(*, route: str = "tail", extra_frame: int = 0) -> tuple[Doc, Doc]:
    """One clean, invented ordinary invocation; see README for sample CLI usage."""
    layout = {"schema": "w24-abi-layout/v1", "route": route, "stack": [0x1000, 0x3000],
              "caller_sites": [[CALLER, 4]], "outer_end": OUTER + 0x80,
              "source_end": SOURCE + 0x100, "forward_end": FORWARD + 0x80,
              "publisher_end": PUBLISHER + 0x40}
    outer_sp = 0x2F00
    outer = _call(11, "outer", OUTER, _jal(CALLER, OUTER), outer_sp, [1, 3])
    rows = [outer]
    parent_sp = outer_sp
    source = None
    if route == "linked":
        parent_sp -= 0x30
        source = _call(12, "source", SOURCE, _jal(OUTER + 0x10, SOURCE), parent_sp, [1, 3])
        rows.append(source)

    helper_sp = parent_sp - 0x50 - extra_frame
    p = helper_sp + 7
    pop = _call(13, "pop", POP, _jal(SOURCE + 0x10, POP), helper_sp, [])
    f_edge = {"pc": SOURCE + 0x20, "size": 2, "word": 0x9282, "rs1_value": FORWARD}
    forward = _call(14, "forward", FORWARD, f_edge, helper_sp, [0x10000, 72, 17, 0x12000, p],
                    {"addr": p, "size": 1, "value": 0})
    local = {"kind": "stack", "id": 14, "op": "r", "pc": FORWARD + 0x10,
             "sp": helper_sp - 0x20, "addr": helper_sp - 0x10, "size": 4, "value": 0x12345678}
    write = dict(local, op="w", addr=p, size=1, value=1, pc=FORWARD + 0x18)
    read = dict(write, op="r", pc=FORWARD + 0x20)
    f_return = _ret(forward, FORWARD + 0x48, 0, band={"addr": p, "size": 1, "value": 1})
    pub_edge = {"pc": SOURCE + 0x40, "size": 4, "word": 0xFFC280E7,
                "rs1_value": PUBLISHER + 5}  # jalr x1,-4(x5), low target bit cleared
    pub = _call(15, "publisher", PUBLISHER, pub_edge, helper_sp, [1, 1])
    rows.extend([pop, _ret(pop, POP + 0x34, 4096, compressed=True), forward, local, write,
                 read, f_return, pub, _ret(pub, PUBLISHER + 0x20, 1)])
    if source is not None:
        rows.extend([_ret(source, SOURCE + 0xA0, 1), _ret(outer, OUTER + 0x38, 1)])
    else:
        rows.append(_ret(outer, SOURCE + 0xA0, 1))
    trace = {"schema": "w24-abi-history/v1", "events": rows}
    renumber(trace)
    return layout, trace


def check(layout: Doc, trace: Doc, *, expected: str | None = None) -> Summary:
    return verify(json.dumps(layout), json.dumps(trace), expect_abi_sha256=expected)


def repeat_helpers(trace: Doc) -> None:
    rows = trace["events"]
    repeated = deepcopy(rows[1:8])  # second pop and forward, same sites, new dynamic IDs
    for row in repeated:
        row["id"] += 100
    repeated[2]["band"]["value"] = 1
    rows[8:8] = repeated
    rows[15]["args"][1] = 2  # publisher sees two successes
    renumber(trace)


class HistoryTests(unittest.TestCase):
    def test_clean_tail_and_independent_projection_digest(self) -> None:
        layout, trace = fixture()
        summary = check(layout, trace)
        self.assertEqual(summary.events, 11)
        self.assertEqual(summary.calls, {"outer": 1, "source": 0, "pop": 1, "forward": 1, "publisher": 1})
        self.assertEqual(summary.outer_a0, 1)
        self.assertEqual(summary.band_ptr, 0x2EB7)
        projection = [
            ["call", "outer", 1, 3], ["call", "pop"], ["return", "pop", 4096],
            ["call", "forward", 0x10000, 72, 17, 0x12000, "band_out", 0],
            ["w", "band_out", 1, 1], ["r", "band_out", 1, 1], ["return", "forward", 0, 1],
            ["call", "publisher", 1, 1], ["return", "publisher", 1], ["return", "outer", 1],
        ]
        payload = json.dumps(["w24-abi-projection/v1", projection], separators=(",", ":")).encode("ascii")
        expected = hashlib.sha256(payload).hexdigest()
        self.assertEqual(summary.abi_sha256, expected)
        self.assertEqual(check(layout, trace, expected=expected), summary)

    def test_clean_linked_outer_and_source_frames(self) -> None:
        layout, trace = fixture(route="linked")
        summary = check(layout, trace)
        self.assertEqual((summary.events, summary.calls["source"], summary.band_ptr), (13, 1, 0x2E87))

    def test_different_layout_keeps_normalized_digest_not_evidence_digest(self) -> None:
        base = check(*fixture())
        moved = check(*fixture(extra_frame=0x20))
        self.assertNotEqual(base.band_ptr, moved.band_ptr)
        self.assertNotEqual(base.evidence_sha256, moved.evidence_sha256)
        self.assertEqual(base.abi_sha256, moved.abi_sha256)

    def test_no_helper_invocation(self) -> None:
        layout, trace = fixture()
        rows = trace["events"]
        trace["events"] = [rows[0], dict(rows[-1], a0=0)]
        renumber(trace)
        summary = check(layout, trace)
        self.assertEqual(summary.outer_a0, 0)
        self.assertIsNone(summary.band_ptr)
        self.assertEqual(sum(summary.calls.values()), 1)

    def test_repeated_call_sites_with_fresh_ids(self) -> None:
        layout, trace = fixture()
        repeat_helpers(trace)
        summary = check(layout, trace)
        self.assertEqual((summary.calls["pop"], summary.calls["forward"]), (2, 2))

    def test_every_proper_prefix_is_rejected(self) -> None:
        for route in ("tail", "linked"):
            layout, trace = fixture(route=route)
            rows = trace["events"]
            for stop in range(len(rows)):
                with self.subTest(route=route, stop=stop):
                    with self.assertRaisesRegex(VerificationError, "unclosed|missing complete outer"):
                        check(layout, dict(trace, events=rows[:stop]))

    def test_unmatched_and_crossed_returns(self) -> None:
        layout, trace = fixture()
        rows = trace["events"]
        with self.assertRaisesRegex(VerificationError, "no matching active call"):
            check(layout, dict(trace, events=[dict(rows[2], seq=0)]))
        rows[2]["id"] = rows[0]["id"]
        with self.assertRaisesRegex(VerificationError, "no matching active call"):
            check(layout, trace)

    def test_duplicate_id_even_after_return(self) -> None:
        layout, trace = fixture()
        rows = trace["events"]
        rows[3:3] = deepcopy(rows[1:3])
        renumber(trace)
        with self.assertRaisesRegex(VerificationError, "duplicate call id"):
            check(layout, trace)

    def test_duplicate_return_and_trailing_outer(self) -> None:
        layout, trace = fixture()
        rows = trace["events"]
        extra = deepcopy(rows[2])
        rows.insert(3, extra)
        renumber(trace)
        with self.assertRaisesRegex(VerificationError, "no matching active call"):
            check(layout, trace)
        rows.pop(3)
        rows.append(deepcopy(rows[0]))
        renumber(trace)
        with self.assertRaisesRegex(VerificationError, "trailing event"):
            check(layout, trace)

    def test_preserve_each_saved_register(self) -> None:
        for name in REGS:
            with self.subTest(reg=name):
                layout, trace = fixture()
                trace["events"][2]["at"]["saved"][name] += 16
                with self.assertRaisesRegex(VerificationError, f"callee-saved mismatch: {name}"):
                    check(layout, trace)

    def test_band_cannot_point_into_outer_wrappers_frame(self) -> None:
        layout, trace = fixture(route="linked")
        rows = trace["events"]
        wrapper_owned = rows[1]["at"]["saved"]["sp"]
        rows[4]["args"][4] = wrapper_owned
        rows[4]["band"]["addr"] = wrapper_owned
        with self.assertRaisesRegex(VerificationError, "immediate caller's live frame"):
            check(layout, trace)

    def test_band_stable_within_one_caller(self) -> None:
        layout, trace = fixture()
        repeat_helpers(trace)
        second = trace["events"][10]
        second["args"][4] += 1
        second["band"]["addr"] += 1
        with self.assertRaisesRegex(VerificationError, "band pointer changed"):
            check(layout, trace)

    def test_only_exact_forward_byte_can_cross_frames(self) -> None:
        for field, delta in (("addr", 1), ("size", 1)):
            with self.subTest(field=field):
                layout, trace = fixture()
                trace["events"][5][field] += delta
                with self.assertRaisesRegex(VerificationError, "cross-frame access"):
                    check(layout, trace)
        layout, trace = fixture()
        rows = trace["events"]
        rows.insert(2, dict(rows[5], id=rows[1]["id"], pc=POP + 0x10))
        renumber(trace)
        with self.assertRaisesRegex(VerificationError, "cross-frame access"):
            check(layout, trace)

    def test_band_access_and_samples_are_consistent(self) -> None:
        layout, trace = fixture()
        trace["events"][6]["value"] = 0
        with self.assertRaisesRegex(VerificationError, "band read disagrees"):
            check(layout, trace)
        layout, trace = fixture()
        trace["events"][7]["band"]["addr"] += 1
        with self.assertRaisesRegex(VerificationError, "forward return sample disagrees"):
            check(layout, trace)
        layout, trace = fixture()
        trace["events"][3]["band"]["addr"] += 1
        with self.assertRaisesRegex(VerificationError, "address does not equal a4"):
            check(layout, trace)

    def test_forward_needs_a_write_even_if_sample_unchanged(self) -> None:
        layout, trace = fixture()
        rows = trace["events"]
        rows[6]["value"] = rows[7]["band"]["value"] = rows[3]["band"]["value"]
        del rows[5]
        renumber(trace)
        with self.assertRaisesRegex(VerificationError, "without a recorded band write"):
            check(layout, trace)


if __name__ == "__main__":
    unittest.main()
