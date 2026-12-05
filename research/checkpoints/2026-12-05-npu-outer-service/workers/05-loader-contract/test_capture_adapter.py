"""Exercise the directory adapter with inert files; real W24 replay is opt-in."""
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from capture_adapter import actual_inputs
from loader_result import CheckError, ReplayReport, verify


_ACCEPTED = ("candidate", "previous", "repeated")
_REFUSED = ("mixed-code", "mixed-data", "corrupt-data-payload",
            "new-code-parent-data", "parent-code-new-data")
_ENV = ("W24_LOADER_CAPTURE", "W24_LOADER_BINARY", "W24_LOADER_SOURCE", "W24_HERE", "W23_HERE")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _json_write(path, value):
    raw = (json.dumps(value, sort_keys=True) + "\n").encode("utf-8")
    path.write_bytes(raw)
    return raw


def _generation(code):
    # Inert, invented bytes with only the descriptor/code-digest relationship.
    raw = bytes(25600 + 64) + hashlib.sha256(code).digest() + b"end"
    return code, raw, b"!" + raw[1:]


def _flip(raw, i):
    return raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:]


def _pins(code, data):
    return dict(code=_sha(code), data=_sha(data))


def _receipt(generation, reference, observer):
    code, data, runtime = generation
    raw = _pins(code, data)
    return dict(build=raw, physical=False, production_selected=False,
                loader=dict(**observer, production_selected=False,
                            rows=dict(candidate=dict(raw, runtime_data=_sha(runtime)),
                                      parent=_pins(*reference))))


def _measurements(ok):
    return dict(result=0 if ok else -22, requests=2, checked_pair=ok,
                copies=2 if ok else 0, io_reads=19 if ok else 0, io_writes=14 if ok else 0,
                module_pins=1 if ok else 0, random_calls=1 if ok else 0,
                published=ok, exposed=ok)


class CaptureAdapterTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root, self.w24, self.w23 = (self.base / name for name in ("capture", "w24", "w23"))
        for directory in (self.root, self.w24, self.w23):
            directory.mkdir()
        self.binary, self.source = self.base / "observer.bin", self.base / "observer.c"
        binary_bytes, source_bytes = b"inert observer object", b"inert source object"
        self.binary.write_bytes(binary_bytes)
        self.source.write_bytes(source_bytes)
        self.env = dict(zip(_ENV, map(str, (self.root, self.binary, self.source, self.w24, self.w23))))

        self.candidate = _generation(b"CC")
        self.previous = _generation(b"PP")
        cc, cd, cr = self.candidate
        pc, pd, pr = self.previous
        rc, rd, _ = _generation(b"RR")
        corrupt = _flip(cd, 0x124)
        observer = dict(binary=_sha(binary_bytes), kernel_source=_sha(source_bytes))
        self.previous_receipt = self.w23 / "FULL_PAIR.json"
        prior = _json_write(self.previous_receipt, _receipt(self.previous, (rc, rd), observer))
        self.current_receipt = self.w24 / "PAIR.json"
        self.current = _receipt(self.candidate, (rc, rd), observer)
        self.current["build"].update(parent=_sha(prior), parent_code=_sha(pc), parent_data=_sha(pd))
        self.current["loader"]["rows"]["corrupt-data-payload"] = _pins(cc, corrupt)
        _json_write(self.current_receipt, self.current)

        # These synthetic rows stand in only for the test inputs, never for host measurements.
        inputs = {
            "candidate": (cc, cd, cr), "previous": (pc, pd, pr), "repeated": (cc, cd, cr),
            "mixed-code": (cc, rd, None), "mixed-data": (rc, cd, None),
            "corrupt-data-payload": (cc, corrupt, None), "new-code-parent-data": (cc, pd, None),
            "parent-code-new-data": (pc, cd, None),
        }
        for name, (code, data, runtime) in inputs.items():
            case = self.root / name
            case.mkdir()
            ok = runtime is not None
            _json_write(case / "row.json", _measurements(ok))
            (case / "CODE.bin").write_bytes(code)
            (case / "DATA.bin").write_bytes(data)
            (case / "CODE-copied.bin").write_bytes(code if ok else b"\xa5" * len(code))
            (case / "DATA-published.bin").write_bytes(runtime if ok else b"\xa5" * len(data))

    def replay_synthetic(self):
        # Exercise the real verifier without requiring the historical observer bytes.
        # Production actual_inputs has no way to select this synthetic profile.
        def check(policy, packet, *, profile):
            self.assertEqual(profile, "w24")
            return verify(policy, packet, profile="synthetic")

        with patch.dict(os.environ, self.env, clear=True), patch("capture_adapter.verify", side_effect=check):
            return actual_inputs()

    def test_reads_all_eight_and_leaves_files_unchanged(self):
        before = {p: p.read_bytes() for p in self.base.rglob("*") if p.is_file()}
        self.assertEqual(self.replay_synthetic(), ReplayReport("synthetic", _ACCEPTED, _REFUSED))
        self.assertEqual({p: p.read_bytes() for p in self.base.rglob("*") if p.is_file()}, before)

    def test_no_synthetic_fallback(self):
        with patch.dict(os.environ, self.env, clear=True):
            with self.assertRaisesRegex(CheckError, r"policy\.binary"):
                actual_inputs()

    def test_does_not_predict_or_coerce_the_repeat_measurements(self):
        _json_write(self.root / "repeated" / "row.json", dict(_measurements(True), copies=2.0))
        with self.assertRaisesRegex(CheckError, r"rows\.repeated\.copies"):
            self.replay_synthetic()

    def test_row_cannot_supply_its_own_snapshot_pin(self):
        _json_write(self.root / "candidate" / "row.json", dict(_measurements(True), code=_sha(self.candidate[0])))
        with self.assertRaisesRegex(CheckError, "reserved measurement fields"):
            self.replay_synthetic()

    def test_repeated_publication_is_read_not_inherited(self):
        (self.root / "repeated" / "DATA-published.bin").write_bytes(self.previous[2])
        with self.assertRaisesRegex(CheckError, r"rows\.repeated\.runtime_data"):
            self.replay_synthetic()

    def test_alike_refusals_cannot_exchange_fresh_input_snapshots(self):
        left = self.root / "mixed-code" / "DATA.bin"
        right = self.root / "new-code-parent-data" / "DATA.bin"
        ldata, rdata = left.read_bytes(), right.read_bytes()
        left.write_bytes(rdata)
        right.write_bytes(ldata)
        with self.assertRaisesRegex(CheckError, r"rows\.mixed-code\.data"):
            self.replay_synthetic()

    def test_refusal_needs_the_actual_untouched_output_bytes(self):
        path = self.root / "parent-code-new-data" / "CODE-copied.bin"
        sentinel = path.read_bytes()
        path.write_bytes(b"x" + sentinel[1:])
        with self.assertRaisesRegex(CheckError, r"rows\.parent-code-new-data\.copied: sentinel changed"):
            self.replay_synthetic()
        path.unlink()
        with self.assertRaisesRegex(CheckError, r"CODE-copied\.bin: expected a regular file"):
            self.replay_synthetic()

    def test_receipt_must_name_the_exact_direct_predecessor(self):
        self.previous_receipt.write_bytes(self.previous_receipt.read_bytes() + b"\n")
        with self.assertRaisesRegex(CheckError, "wrong direct W23 FULL_PAIR.json predecessor"):
            self.replay_synthetic()

    def test_rehashes_the_supplied_observer_and_source(self):
        for path, key in ((self.binary, "binary"), (self.source, "kernel_source")):
            with self.subTest(key=key):
                original = path.read_bytes()
                path.write_bytes(b"other byte object")
                with self.assertRaisesRegex(CheckError, rf"loader\.{key}"):
                    self.replay_synthetic()
                path.write_bytes(original)

    def test_exact_payload_bit_even_if_wrong_snapshot_matches_receipt_pin(self):
        wrong = _flip(self.candidate[1], 0x125)  # Still same-length and confined to payload.
        (self.root / "corrupt-data-payload" / "DATA.bin").write_bytes(wrong)
        self.current["loader"]["rows"]["corrupt-data-payload"]["data"] = _sha(wrong)
        _json_write(self.current_receipt, self.current)
        with self.assertRaisesRegex(CheckError, "only bit 0 at raw DATA byte 0x124"):
            self.replay_synthetic()


@unittest.skipUnless(all(os.environ.get(name) for name in _ENV), "optional local W24 capture not configured")
class HostCaptureTests(unittest.TestCase):
    def test_eight_host_captures(self):
        self.assertEqual(actual_inputs(), ReplayReport("w24", _ACCEPTED, _REFUSED))


if __name__ == "__main__":
    unittest.main()
