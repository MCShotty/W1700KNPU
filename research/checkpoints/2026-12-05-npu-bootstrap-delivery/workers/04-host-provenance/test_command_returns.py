"""Run with python -m unittest test_command_returns; the actual test needs local mounts."""

import struct
import unittest

from actual import _Body, check
from command_returns import COMMAND, CheckError, _check_command


class ActualCommandReturnsTests(unittest.TestCase):
    def test_actual_joined_command_returns(self):
        evidence = check()["command_returns"]
        self.assertEqual(evidence["buffer_read_scope"],
                         "CPU instructions in the 12-byte shared source after bus return "
                         "until command caller resumes")
        self.assertIs(evidence["includes_modeled_kernel_memcpy"], False)
        self.assertEqual(evidence["service_copies"], "not determined")
        self.assertIs(evidence["new_messages"], False)
        self.assertIs(evidence["physical"], False)
        self.assertEqual(evidence["cohorts"].keys(), {"parent", "child"})
        replies = [
            "465096b47991ab6a9b3f5e27b35f5bea8c3150e2156be9690dc99683e6e9ecd8",
            "72740f761beeb3e33f8a2a46381744f1d6485493f2819136857687c72a8a11a8",
            "b883df7703600bb3a3d9b7a4a767625cb29d6eb641ef7fc493235af7a427d409",
            "956209b565946ada96dcca5f117d405fdd2863adb5c3f807809bdc5ff1c59741",
            "70d996fe692059c8afe7f76cb995fa648516c536f0b64cff0d52623c22f9637d",
            "77d9b2037709e0886a2debe79e68745400af630bd69f43d03be4b656124cc8e8",
        ]
        for side in ("parent", "child"):
            with self.subTest(side=side):
                result = evidence["cohorts"][side]
                commands = result["commands"]
                self.assertEqual(result["ret_count"], 6)
                self.assertEqual(result["delay_primitive_entries"], 60)
                self.assertEqual([r["api"] for r in commands], [18, 32, 8, 23, 7, 12])
                self.assertEqual([r["serial"] for r in commands], list(range(2, 8)))
                self.assertEqual([r["entry_pc"] for r in commands], ["0x12003728"] * 6)
                self.assertEqual([r["call_pc"] for r in commands],
                                 ["0x12003aa8"] + ["0x12003ad8"] * 4 + ["0x12003af8"])
                self.assertEqual([r["ret_pc"] for r in commands], ["0x120037cc"] * 6)
                self.assertEqual([r["resume_pc"] for r in commands],
                                 ["0x12003aac"] + ["0x12003adc"] * 4 + ["0x12003afc"])
                self.assertEqual([r["bus_reply"] for r in commands], replies)
                self.assertEqual([r["status"] for r in commands], [0] * 6)
                self.assertEqual([r["post_reply_flag_reads"] for r in commands], [[7]] * 6)
                self.assertEqual([r["post_reply_source_reads"] for r in commands], [[]] * 6)
                self.assertEqual([r["delay_entries"] for r in commands], [10] * 6)


def _control(bl=0x97fffffc, ret=0xd65f03c0):
    # Tiny byte views for validation only: BL at 0x1010 branches to 0x1000.
    caller = _Body(0x1010, struct.pack("<II", bl, 0xd503201f))
    callee = _Body(0x1000, struct.pack("<I", ret))
    entry = [COMMAND, 0x1000, 0x1014, 0x8000]
    frame = {"api": 18, "serial": 2, "flags": 7, "reply": "a" * 64}
    row = {"api": 18, "phase": "replied", "entry": 0x1000, "link": 0x1014, "sp": 0x8000,
           "real_return": [0x1000, 0x1014, 0x8000, 0], "resume": 0x1014,
           "events": ["bus-return", "regmap-status", "command-ret", "caller-resume"],
           "bus_reply": frame["reply"], "post_reply_flag_reads": [7],
           "post_reply_source_reads": [], "delay_entries": 10}
    return row, entry, frame, caller, callee


class CommandReturnControls(unittest.TestCase):
    def test_metadata_only_cannot_substitute_for_instruction_bytes(self):
        row, entry, frame, caller, callee = _control()
        self.assertEqual(_check_command(row, entry, frame, caller, callee, "control")["status"], 0)
        # Keep the same PCs and all trace metadata; remove either text view.
        for memory, command, missing in ((caller._replace(data=b""), callee, "call"),
                                         (caller, callee._replace(data=b""), "return")):
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(CheckError, missing + " instruction.*file-backed"):
                    _check_command(row, entry, frame, memory, command, "metadata-only")

    def test_metadata_only_cannot_substitute_for_observations(self):
        for field in ("real_return", "resume", "post_reply_source_reads"):
            with self.subTest(field=field):
                row, entry, frame, caller, callee = _control()
                del row[field]
                with self.assertRaisesRegex(CheckError, field):
                    _check_command(row, entry, frame, caller, callee, "metadata-only")

    def test_instruction_disagreements(self):
        for changes, diagnostic in (({"bl": 0xd503201f}, "not AArch64 BL"),
                                    ({"bl": 0x97fffffd}, "signed BL target"),
                                    ({"ret": 0xd65f0000}, "RET x30")):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(CheckError, diagnostic):
                    _check_command(*_control(**changes), where="control")

    def test_observation_disagreements(self):
        for field, value in (("real_return", [0x1000, 0x1018, 0x8000, 0]),
                             ("real_return", [0x1000, 0x1014, 0x8010, 0]),
                             ("real_return", [0x1000, 0x1014, 0x8000, 1]),
                             ("resume", 0x1018), ("post_reply_flag_reads", [6]),
                             ("post_reply_source_reads", [0]), ("bus_reply", "b" * 64),
                             ("delay_entries", 9)):
            with self.subTest(field=field, value=value):
                row, entry, frame, caller, callee = _control()
                row[field] = value
                with self.assertRaisesRegex(CheckError, field):
                    _check_command(row, entry, frame, caller, callee, "control")


if __name__ == "__main__":
    unittest.main()
