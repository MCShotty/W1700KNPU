"""Check fixed local records; optionally exercise two separate hosted libraries."""

import argparse
import ctypes
from pathlib import Path
import unittest

from kernels import read_byte, read_word

# Opaque local filler, followed by four test octets. These are not messages.
_PREFIX = b"cpu-only"
_CASES = (
    ("zero", _PREFIX + b"\x00\x00\x00\x00", 0x00, 0x00000000),
    ("lane-9", _PREFIX + b"\x00\x93\x00\x00", 0x00, 0x00009300),
    ("lane-10", _PREFIX + b"\x00\x00\xa5\x00", 0x00, 0x00A50000),
    ("lane-11", _PREFIX + b"\x00\x00\x00\x80", 0x00, 0x80000000),
    ("byte-only", _PREFIX + b"\xe1\x00\x00\x00", 0xE1, 0x000000E1),
    ("distinct-lanes", _PREFIX + b"\xe1\x23\x45\x67", 0xE1, 0x674523E1),
    ("other-prefix", b"offline!" + b"\xe1\x23\x45\x67", 0xE1, 0x674523E1),
    ("low-7f", _PREFIX + b"\x7f\x23\x45\x67", 0x7F, 0x6745237F),
    ("low-80", _PREFIX + b"\x80\x23\x45\x67", 0x80, 0x67452380),
    ("all-ones", _PREFIX + b"\xff\xff\xff\xff", 0xFF, 0xFFFFFFFF),
)
_LEFT = bytes.fromhex("c7 d4 a2 99 f0 5a 1b 6e")
_RIGHT = bytes.fromhex("4d 31 f1 b5 b6 e8 3c 87")
_OCTET_PTR = ctypes.POINTER(ctypes.c_uint8)
# Eight guard octets, twelve record octets, eight guard octets. Backing the
# arena with words also aligns the record and its payload for word readers.
_ARENA = ctypes.c_uint32 * 7


def _checks():
    for case, record, byte_value, word_value in _CASES:
        yield case, record, "w29_read_byte", read_byte, byte_value
        yield case, record, "w29_read_word", read_word, word_value


class ReferenceTests(unittest.TestCase):
    def test_values_from_immutable_records(self):
        for case, record, symbol, read, expected in _checks():
            with self.subTest(case=case, reader=symbol):
                self.assertEqual(read(record), expected)

    def test_values_and_preservation_from_signed_byte_views(self):
        for case, record, symbol, read, expected in _checks():
            with self.subTest(case=case, reader=symbol):
                before = _LEFT + record + _RIGHT
                arena = bytearray(before)
                start = len(_LEFT)
                view = memoryview(arena)[start : start + len(record)].cast("b")
                value = read(view)
                self.assertEqual(bytes(arena), before, "snapshot or neighbor changed")
                self.assertEqual(value, expected)


def _load(path, byte_type):
    library = ctypes.CDLL(str(path), mode=ctypes.RTLD_LOCAL)
    library.w29_read_byte.argtypes = [_OCTET_PTR]
    library.w29_read_byte.restype = byte_type
    library.w29_read_word.argtypes = [_OCTET_PTR]
    library.w29_read_word.restype = ctypes.c_uint32
    return library


class HostedTests(unittest.TestCase):
    proposal_path = None
    canonical_path = None
    canonical_byte_type = ctypes.c_uint32

    @classmethod
    def setUpClass(cls):
        if cls.proposal_path is None:
            raise unittest.SkipTest("pass --proposal to test_kernels.py for hosted tests")
        cls.proposal = _load(cls.proposal_path, ctypes.c_uint32)
        cls.canonical = None
        if cls.canonical_path is not None:
            cls.canonical = _load(cls.canonical_path, cls.canonical_byte_type)

    def _guarded_read(self, library, label, symbol, record):
        self.assertEqual(len(record), 12)
        before = _LEFT + record + _RIGHT
        arena = _ARENA.from_buffer_copy(before)
        pointer = ctypes.cast(ctypes.byref(arena, len(_LEFT)), _OCTET_PTR)
        value = getattr(library, symbol)(pointer)
        self.assertEqual(bytes(arena), before, f"{label}: snapshot or neighbor changed")
        return value

    def test_proposal_against_fixed_values(self):
        for case, record, symbol, _, expected in _checks():
            with self.subTest(case=case, reader=symbol):
                self.assertEqual(
                    self._guarded_read(self.proposal, "proposal", symbol, record),
                    expected,
                )

    def test_canonical_parity(self):
        if self.canonical is None:
            self.skipTest("no separately supplied --canonical library")
        for case, record, symbol, read, expected in _checks():
            with self.subTest(case=case, reader=symbol):
                # Fresh, identically initialized arenas isolate the two calls.
                proposed = self._guarded_read(self.proposal, "proposal", symbol, record)
                canonical = self._guarded_read(self.canonical, "canonical", symbol, record)
                self.assertEqual(proposed, canonical, "proposal vs canonical")
                self.assertEqual(canonical, expected, "canonical vs fixed value")
                self.assertEqual(canonical, read(record), "canonical vs Python reference")


def _library_path(text: str) -> Path:
    try:
        path = Path(text).expanduser().resolve(strict=True)
        if not path.is_file():
            raise ValueError(f"not a regular file: {path}")
    except (OSError, RuntimeError, ValueError) as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proposal", type=_library_path, metavar="LIB")
    parser.add_argument("--canonical", type=_library_path, metavar="LIB")
    parser.add_argument("--canonical-byte-abi", choices=("u32", "u8"),
                        help="documented canonical byte return type (default: u32)")
    args = parser.parse_args()
    if args.canonical_byte_abi is not None and args.canonical is None:
        parser.error("--canonical-byte-abi requires --canonical")
    if args.canonical is not None:
        if args.proposal is None:
            parser.error("--canonical requires --proposal")
        if args.proposal.samefile(args.canonical):
            parser.error("proposal and canonical must be separate library files")

    HostedTests.proposal_path = args.proposal
    HostedTests.canonical_path = args.canonical
    HostedTests.canonical_byte_type = (
        ctypes.c_uint8 if args.canonical_byte_abi == "u8" else ctypes.c_uint32
    )
    loader = unittest.TestLoader()
    suite = unittest.TestSuite(
        loader.loadTestsFromTestCase(cls) for cls in (ReferenceTests, HostedTests)
    )
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
