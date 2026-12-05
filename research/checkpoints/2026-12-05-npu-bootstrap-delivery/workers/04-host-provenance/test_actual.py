"""Run with python -m unittest test_actual. The integration test requires the local mounts."""

import struct
import unittest

from actual import CheckError, MEMORY, SESSION, _Elf, _check_transfer, check


class ActualTests(unittest.TestCase):
    def test_local_delivery(self):
        result = check()
        self.assertEqual(result["provider_bodies"], 3)
        self.assertEqual(result["cohorts"], {
            side: {"commands": 6, "joined_sets": 6, "result": 0}
            for side in ("parent", "child")
        })
        self.assertEqual(result["bl_target"], "0x12003a60")
        self.assertEqual(result["resume_pc"], "0x12003ce0")


def _control(bl=0x97fffffc, ret=0xd65f03c0):
    # A tiny file-backed RX span: BL at 0x1010 has imm26=-4.
    # No code is run and these bytes never replace an actual input.
    nop = 0xd503201f
    text = struct.pack("<6I", ret, nop, nop, nop, bl, nop)
    header = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 2, 183, 1,
                         0x1010, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    segment = struct.pack("<IIQQQQQQ", 1, 5, 120, 0x1000, 0x1000, len(text), len(text), 1)
    elf = _Elf(header + segment + text)
    origins = {}
    bodies = {SESSION: elf.body(SESSION, 0x1010, 8, origins, SESSION),
              MEMORY: elf.body(MEMORY, 0x1000, 8, origins, MEMORY)}
    host = {"provider_call": {"call_pc": 0x1010, "call_word": bl, "link": 0x1014, "sp": 0x8000},
            "provider_ret": [MEMORY, 0x1000, 0x1014, 0x8000, 0],
            "caller_resume": [0x1014, 0x1014, 0x8000, 0]}
    return host, bodies


class TransferControls(unittest.TestCase):
    def test_signed_target_and_ret_from_elf(self):
        host, bodies = _control()
        proof = _check_transfer(host, bodies, "control")
        self.assertEqual((proof.target, proof.link, proof.sp, proof.result), (0x1000, 0x1014, 0x8000, 0))
        # Even if the reported and file words agree, a BL to the wrong entry fails.
        host, bodies = _control(bl=0x97fffffd)
        with self.assertRaisesRegex(CheckError, "signed BL target"):
            _check_transfer(host, bodies, "control")
        host, bodies = _control(ret=0xd503201f)
        with self.assertRaisesRegex(CheckError, "RET x30"):
            _check_transfer(host, bodies, "control")

    def test_return_observations_not_inferred_from_opcode(self):
        for field, column, value in (("provider_ret", 3, 0x8010), ("provider_ret", 4, 1),
                                     ("caller_resume", 0, 0x1018), ("caller_resume", 1, 0x1010)):
            with self.subTest(field=field, column=column):
                host, bodies = _control()
                host[field][column] = value
                with self.assertRaisesRegex(CheckError, field):
                    _check_transfer(host, bodies, "control")


if __name__ == "__main__":
    unittest.main()
