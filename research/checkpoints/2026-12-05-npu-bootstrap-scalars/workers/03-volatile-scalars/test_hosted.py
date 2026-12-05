"""Offline differential tests for two trusted, separate hosted shared objects.

Build and run in a fresh Python process, with the supplied hosted reference:
    cc -std=c11 -O2 -fPIC -shared proposal.c -o libw30_proposal.so
    export W30_PROPOSAL_LIB="$PWD/libw30_proposal.so"
    export W30_FIRMWARE_LIB=/path/to/reference-hosted.so
    python3 -m unittest -v test_hosted

Writes are 0 or 1 in process-local storage only; the nominal firmware call
uses 0. The tests observe the declared ctypes ABI and values, not native
register preservation, firmware call counts, or the reference's C types.
"""

import ctypes
import os
from pathlib import Path
import unittest

BOOLS = (0, 1)
BAND_LINE = 0x232B


def library_path(variable):
    setting = os.environ.get(variable)
    if not setting:
        raise RuntimeError(f"Set {variable} to a hosted shared object")
    path = Path(setting).resolve(strict=True)
    if not path.is_file():
        raise RuntimeError(f"{variable} must name a regular file")
    return path


class HostedScalars:
    def __init__(self, path):
        self.lib = ctypes.CDLL(str(path), mode=ctypes.RTLD_LOCAL)
        self.store = self.lib.w30_flag_store
        self.store.argtypes = (ctypes.c_uint32,)
        self.store.restype = None
        self.read = self.lib.w30_flag_read
        self.read.argtypes = ()
        self.read.restype = ctypes.c_uint32
        self.band = self.lib.w30_band_line
        self.band.argtypes = ()
        self.band.restype = ctypes.c_uint32


class TestHostedScalars(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        proposal_path = library_path("W30_PROPOSAL_LIB")
        firmware_path = library_path("W30_FIRMWARE_LIB")
        if proposal_path.samefile(firmware_path):
            raise RuntimeError("W30_PROPOSAL_LIB and W30_FIRMWARE_LIB must be distinct files")
        cls.proposal = HostedScalars(proposal_path)
        cls.firmware = HostedScalars(firmware_path)
        # Named symbol in our own hosted library; no reference data symbol needed.
        cls.proposal_byte = ctypes.c_uint8.in_dll(cls.proposal.lib, "w30_force_value")

    def setUp(self):
        p = self.proposal_byte.value
        f = self.firmware.read()
        self.assertIn(p, BOOLS, "unexpected initial proposal byte")
        self.assertIn(f, BOOLS, "unexpected initial reference flag")
        self.addCleanup(self.restore_flags, p, f)
        self.assert_flags(p, f)

    def restore_flags(self, p, f):
        self.proposal.store(p)
        self.firmware.store(f)
        self.assert_flags(p, f)

    def assert_flags(self, p, f):
        self.assertEqual(self.proposal_byte.value, p)
        for sample in range(3):
            got_p = self.proposal.read()
            self.assertEqual(self.proposal_byte.value, p, "proposal read changed its byte")
            got_f = self.firmware.read()
            self.assertEqual(self.proposal_byte.value, p, "reference read changed proposal byte")
            self.assertEqual((got_p, got_f), (p, f), f"read sample {sample + 1}")

    def assert_band_preserves_flags(self, p, f):
        got_p = self.proposal.band()
        self.assert_flags(p, f)
        got_f = self.firmware.band()
        self.assert_flags(p, f)
        self.assertEqual(got_p, got_f)
        self.assertEqual(got_p, BAND_LINE)  # Checks all 32 observed bits, not just the low byte.

    def test_scalar_abi_and_differential_values(self):
        self.assertEqual(ctypes.sizeof(ctypes.c_uint32), 4)
        for obj in (self.proposal, self.firmware):
            self.assertEqual(obj.store.argtypes, (ctypes.c_uint32,))
            self.assertIsNone(obj.store.restype)
            for fn in (obj.read, obj.band):
                self.assertEqual(fn.argtypes, ())
                self.assertIs(fn.restype, ctypes.c_uint32)
        for step, bit in enumerate((0, 1, 0)):
            with self.subTest(step=step, bit=bit):
                self.proposal.store(bit)
                self.firmware.store(bit)
                self.assert_flags(bit, bit)
                self.assert_band_preserves_flags(bit, bit)

    def test_store_isolation(self):
        for bit in BOOLS:
            with self.subTest(bit=bit):
                other = 1 - bit
                self.proposal.store(other)
                self.firmware.store(other)
                self.assert_flags(other, other)
                self.proposal.store(bit)
                self.assert_flags(bit, other)
                self.assert_band_preserves_flags(bit, other)
                self.proposal.store(other)
                self.assert_flags(other, other)
                self.firmware.store(bit)
                self.assert_flags(other, bit)
                self.assert_band_preserves_flags(other, bit)

    def test_proposal_read_observes_named_byte(self):
        self.proposal.store(0)
        self.firmware.store(0)
        self.assert_flags(0, 0)
        for bit in (1, 0):
            with self.subTest(bit=bit):
                self.proposal_byte.value = bit
                self.assert_flags(bit, 0)


if __name__ == "__main__":
    unittest.main()
