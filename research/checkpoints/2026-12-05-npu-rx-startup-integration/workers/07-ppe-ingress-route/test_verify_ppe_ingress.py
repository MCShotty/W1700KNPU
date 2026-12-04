"""Offline synthetic tests. No project binaries, toolchain, or device required."""
import contextlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import verify_ppe_ingress as v

# Independent catalogue expectations. Pinned digests are not fixture bytes.
PINS = {
    "retail": (
        "e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643",
        "61a75afb052feed2ceb2f3023e16f50317c05c78f9c8e564bf01924ce39c7ec1",
    ),
    "historical-q9": (
        "e6bc914ccc087e963a431279fc5759006e7449183da63b97a4c4f9770ae6e525",
        "ad905cb06b54b4f3f84308895c8de1bf9296ccec799bc20ef5aef0d14e000512",
    ),
    "selected-tx7": (
        "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
        "0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf",
    ),
    "experimental-primary": (
        "9abef96dc13eb115d31989f3c363b54bae2d818941f16eb4724f204c7338e47b",
        "00cd54d81c44575e747e75cb3463fe179fd4ab29655f4346612353e7fb3b4cf0",
    ),
    "experimental-w20": (
        "9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e",
        "8544957cbfb079b4e904a2dcfe7344cdf7f99b9fee62f0e817751752bf21adce",
    ),
}
COLD = (
    "5dcbef257985527494e65fee8f727839fdb00af6018dbaa597d71259e82cedf2",
    "bf3c48860d8f68c1f035a231bade0c02e5106b8f110be5267ea339b0ccf23d0d",
)
LOCK = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"
PC = 0x1000
C_RETURN = struct.pack("<H", 0x8082)  # generic c.jr x1 in toy functions
RETURN = struct.pack("<I", 0x00008067)


def jal(pc, target, rd=1):
    d = (target - pc) & 0x1FFFFF
    return struct.pack("<I", 0x6F | (rd << 7) | ((d & 0xFF000)) |
                       ((d & 0x800) << 9) | ((d & 0x7FE) << 20) | ((d & 0x100000) << 11))


def bne_zero(reg, displacement):
    d = displacement & 0x1FFF
    return struct.pack("<I", 0x1063 | (reg << 15) | ((d & 0x800) >> 4) |
                       ((d & 0x1E) << 7) | ((d & 0x7E0) << 20) | ((d & 0x1000) << 19))


def graph(code, calls=()):
    return v.walk_cfg(code, PC, PC, PC + len(code), calls)


class RawBoundaryTests(unittest.TestCase):
    def test_exact_cohort_pins_and_selection_flag(self):
        self.assertEqual(v.PAIR_PINS, PINS)
        self.assertEqual(v.PRODUCTION_LOCK_SHA, LOCK)
        for name, (code, data) in PINS.items():
            with self.subTest(name=name), patch.object(v, "sha", side_effect=(code, data)):
                self.assertEqual(v.check_pair(name, b"synthetic code", b"synthetic data"),
                                 {"code_sha256": code, "data_sha256": data})
                self.assertIs(v.pair_reference(name)["production_selected"], name == "selected-tx7")

    def test_mixes_and_relabels_fail_in_compare_raw_before_fragment_access(self):
        # Exercise the real pair admission path; only the fixture digest provider is mocked.
        inputs = {**PINS, "cold-prefix": COLD}
        with patch.object(v, "initialized_table") as extract:
            for role in PINS.keys() - {"retail"}:
                for code_role, (code, _) in inputs.items():
                    for data_role, (_, data) in inputs.items():
                        if code_role == data_role == role:
                            continue
                        with self.subTest(role=role, code=code_role, data=data_role):
                            digests = PINS["retail"] + (code, data)
                            with patch.object(v, "sha", side_effect=digests):
                                with self.assertRaisesRegex(v.Reject, f"not allowlisted as {role}$"):
                                    v.compare_raw(b"rc", b"rd", b"cc", b"cd", role)
            with patch.object(v, "sha", side_effect=PINS["selected-tx7"]):
                with self.assertRaisesRegex(v.Reject, "not allowlisted as retail$"):
                    v.compare_raw(b"cc", b"cd", b"rc", b"rd", "selected-tx7")
            extract.assert_not_called()

    def test_w20_runtime_data_is_not_raw_data(self):
        code = PINS["experimental-w20"][0]
        runtime = "0c631a0e0fd7e348c67438cb6a9b48904cd559f4615eec1a6087321bced062d8"
        with patch.object(v, "sha", side_effect=(code, runtime)):
            with self.assertRaisesRegex(v.Reject, "not allowlisted as experimental-w20"):
                v.check_pair("experimental-w20", b"code", b"runtime data")

    def test_pair_allowlist_covers_full_files_and_pairing(self):
        full_code, full_data = b"prefix-code-tail", b"prefix-data-tail"
        other_data = b"different approved data"
        toy_pins = {"toy": (v.sha(full_code), v.sha(full_data)),
                    "other": (v.sha(b"other code"), v.sha(other_data))}
        with patch.dict(v.PAIR_PINS, toy_pins):
            self.assertEqual(v.check_pair("toy", full_code, full_data)["code_sha256"], v.sha(full_code))
            for code, data in [(b"code", full_data), (full_code + b"!", full_data), (full_code, other_data)]:
                with self.subTest(code=code, data=data):
                    with self.assertRaisesRegex(v.Reject, "whole-file CODE/DATA digest pair"):
                        v.check_pair("toy", code, data)

    def test_initialized_table_target_and_layout_are_different_failures(self):
        lo = v.TABLE[0] - v.DATA_BASE
        words = struct.pack("<5I", *v.WORDS)
        data = b"\0" * lo + words + b"\xa5" * 8
        self.assertEqual(v.initialized_table(data), words)
        with self.assertRaisesRegex(v.Reject, "layout/neighbours"):
            v.initialized_table(b"\0" * 4 + data)
        with self.assertRaisesRegex(v.Reject, "out of bounds"):
            v.initialized_table(words)
        displaced_target = bytearray(data)
        struct.pack_into("<I", displaced_target, lo + 8, v.WORDS[1])
        with self.assertRaisesRegex(v.Reject, "deinit slot has a changed target"):
            v.initialized_table(displaced_target)

    def test_intervals_exact_and_end_exclusive(self):
        lo, hi = v.CODE_BASE + 1, v.CODE_BASE + 3
        with patch.object(v, "SPANS", {lo: (hi, v.sha(b"ab"))}):
            # Differences immediately outside the interval should not count.
            self.assertEqual(v.compare_spans(b"Xab!", b"Yab?"), v.interval_view())
            with self.assertRaisesRegex(v.Reject, "interval differs"):
                v.compare_spans(b"Xab!", b"Xac!")
            with self.assertRaisesRegex(v.Reject, "differs from s6"):
                v.compare_spans(b"Xac!", b"Xac!")
            with self.assertRaisesRegex(v.Reject, "out of bounds"):
                v.compare_spans(b"Xa", b"Xa")
        self.assertEqual(v.diff_runs(b"abcdef", b"AxcdEf", PC),
                         [[hex(PC), hex(PC + 2)], [hex(PC + 4), hex(PC + 5)]])


class DecoderTests(unittest.TestCase):
    def test_changed_target_even_when_the_same_two_callees_remain(self):
        targets = (0x3406, 0x880)  # positive and negative displacements
        calls = ((PC, targets[0]), (PC + 4, targets[1]))
        unchanged = jal(PC, targets[0]) + jal(PC + 4, targets[1]) + RETURN
        self.assertEqual(graph(unchanged, calls), {
            "end": hex(PC + 12), "calls": sorted(hex(n) for n in targets),
            "reachable_instructions": 3, "returns": [hex(PC + 8)],
        })
        retargeted = jal(PC, targets[1]) + jal(PC + 4, targets[0]) + RETURN
        with self.assertRaisesRegex(v.Reject, "changed call site/target"):
            graph(retargeted, calls)

    def test_backward_join_is_not_polling_but_bad_layout_is_rejected(self):
        c_jump_back_two = struct.pack("<H", 0xBFFD)
        suffix = C_RETURN + c_jump_back_two
        acyclic = bne_zero(8, 6) + suffix
        self.assertEqual(v.decode(acyclic, PC + 6, PC).form, ("c.j", PC + 4))
        self.assertEqual(graph(acyclic)["reachable_instructions"], 3)
        with self.assertRaisesRegex(v.Reject, "lands inside an instruction"):
            graph(bne_zero(8, 2) + suffix)
        with self.assertRaisesRegex(v.Reject, "truncated RV32"):
            graph(acyclic[:2])

    def test_made_up_poll_has_a_real_cfg_cycle_despite_a_return_edge(self):
        # lw x5,0(x10); one forward branch vs. a mutated branch back to the load.
        load = struct.pack("<I", (10 << 15) | (2 << 12) | (5 << 7) | 0x03)
        self.assertEqual(graph(load + bne_zero(5, 4) + C_RETURN)["returns"], [hex(PC + 8)])
        with self.assertRaisesRegex(v.Reject, "control-flow cycle"):
            graph(load + bne_zero(5, -4) + C_RETURN)

    def test_compressed_transfer_and_unresolved_indirect(self):
        # c.jal -2 in a toy scope, with a terminal compressed return.
        toy = struct.pack("<H", 0x3FFD) + C_RETURN
        self.assertEqual(graph(toy, ((PC, PC - 2),))["returns"], [hex(PC + 2)])
        c_branch = struct.pack("<H", 0xC019)  # c.beqz x8,+6
        self.assertEqual(v.decode(c_branch, PC, PC).form, ("c.beqz", 8, PC + 6))
        with self.assertRaisesRegex(v.Reject, "unresolved transfer"):
            graph(struct.pack("<I", (2 << 15) | 0x67))  # jalr x0,0(x2) is not ret


class CliAndReceiptTests(unittest.TestCase):
    def test_static_cli_routes_default_and_each_named_pair(self):
        # Mock only this test's comparison result to observe routing, not to attest raw bytes.
        with tempfile.TemporaryDirectory() as tmp:
            args, blobs = ["static"], []
            for flag in ("retail-code", "retail-data", "candidate-code", "candidate-data"):
                path = Path(tmp) / flag
                blob = (flag + "-synthetic-fixture").encode("ascii")
                path.write_bytes(blob)
                args.extend(("--" + flag, str(path)))
                blobs.append(blob)
            for role in (None, "selected-tx7", "historical-q9", "experimental-primary", "experimental-w20"):
                extra = [] if role is None else ["--candidate", role]
                with self.subTest(role=role), patch.object(v, "compare_raw", return_value={}) as raw:
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(v.main(args + extra), 0)
                    raw.assert_called_once_with(*blobs, role or "selected-tx7")
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                v.main(args + ["--candidate", "cold-prefix"])
            self.assertEqual(cm.exception.code, 2)

    def test_receipt_cli_does_not_promote_catalogue_to_raw_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            baseline, cold, w20, result = (Path(tmp) / n for n in ("s6.json", "s9.json", "s10.json", "out.json"))
            for path, fixture in ((baseline, v.baseline_record()), (cold, v.cold_projection()),
                                  (w20, v.w20_projection())):
                path.write_text(json.dumps(fixture), encoding="utf-8")
            args = ["receipt", "--baseline", str(baseline), "--cold-receipt", str(cold), "--w20-receipt", str(w20)]
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(v.main(args), 0)
            report = json.loads(out.getvalue())
            self.assertIsNone(report["raw_comparison"])
            self.assertFalse(report["assessment"]["external_ingress_block_and_retirement_proven"])
            self.assertTrue(report["selected_tx7_identity_reference_s10"]["production_selected"])
            self.assertFalse(report["earlier_experimental_primary_identity_reference_s9"]["production_selected"])
            self.assertFalse(report["experimental_w20_identity_reference_s10"]["production_selected"])
            result.write_text(out.getvalue(), encoding="utf-8")
            self.assertEqual(v.main(args + ["--check", str(result)]), 0)
            # The new W20 PAIR is not the opaque earlier primary PAIR covered by --primary-pair.
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
                v.main(args + ["--primary-pair", str(w20)])
            self.assertEqual(cm.exception.code, 1)
            self.assertIn("earlier experimental primary PAIR file SHA-256", err.getvalue())

    def test_receipt_parent_roles_lock_and_refusals(self):
        cold, w20 = v.cold_projection(), v.w20_projection()
        tx7_code, tx7_data = PINS["selected-tx7"]
        self.assertEqual((cold["build"]["parent_code"], cold["build"]["parent_data"]),
                         PINS["experimental-primary"])
        self.assertEqual((cold["build"]["code"], cold["build"]["data"]), COLD)
        self.assertEqual((w20["build"]["code"], w20["build"]["raw_data"]), PINS["experimental-w20"])
        self.assertNotEqual(w20["build"]["parent_code"], tx7_code)
        for receipt in (cold, w20):
            self.assertEqual(receipt["loader"]["rows"]["parent"], {"code": tx7_code, "data": tx7_data})
        self.assertEqual(cold["build"]["production_lock_sha256"], LOCK)
        self.assertEqual(w20["build"]["production_lock"], LOCK)
        for make, section, key, value, error in (
            (v.cold_projection, "build", "parent_code", tx7_code, r"build\.parent_code"),
            (v.cold_projection, "build", "production_selected", True, r"build\.production_selected"),
            (v.cold_projection, "loader", "production_selected", True, r"loader\.production_selected"),
            (v.w20_projection, "build", "parent_code", tx7_code, r"build\.parent_code"),
            (v.w20_projection, "build", "production_lock", "0" * 64, r"build\.production_lock"),
        ):
            with self.subTest(key=key, value=value):
                bad = make()
                bad[section][key] = value
                with self.assertRaisesRegex(v.Reject, error + ": value differs"):
                    v.check_json(bad, make(), "identity", subset=True)
        w20["production_selected"] = True
        with self.assertRaisesRegex(v.Reject, "production_selected: value differs"):
            v.check_json(w20, v.w20_projection(), "s10", subset=True)
        w20 = v.w20_projection()
        w20["loader"]["rows"]["mixed-data"]["result"] = 0
        with self.assertRaisesRegex(v.Reject, r"mixed-data\.result: value differs"):
            v.check_json(w20, v.w20_projection(), "s10", subset=True)

    def test_invented_poll_and_ack_are_rejected_by_exact_baseline(self):
        bad = v.baseline_record()
        bad["firmware"]["checked_cfg"]["0x84008c94"]["polls_ingress"] = True
        with self.assertRaisesRegex(v.Reject, r"0x84008c94: missing or unexpected fields"):
            v.check_json(bad, v.baseline_record(), "s6")
        bad = v.baseline_record()
        bad["physical_ppe_tunnel_drain_proven"] = True
        with self.assertRaisesRegex(v.Reject, "physical_ppe_tunnel_drain_proven: value differs"):
            v.check_json(bad, v.baseline_record(), "s6")
        with self.assertRaisesRegex(v.Reject, "duplicate JSON key"):
            v.parse_json(b'{"reply_constant": 0, "reply_constant": 1}')

    def test_source_hooks_not_in_comments_or_other_functions(self):
        wanted = ("join();", "put();")
        v.check_source_order("void f(void) { join(); if (x) { put(); } }", "f", wanted)
        for bad in ("void f(void) { join(); /* put(); */ } void g(void) { put(); }",
                    "void f(void) { put(); join(); }"):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(v.Reject, "missing or out of order"):
                    v.check_source_order(bad, "f", wanted)


if __name__ == "__main__":
    unittest.main()
