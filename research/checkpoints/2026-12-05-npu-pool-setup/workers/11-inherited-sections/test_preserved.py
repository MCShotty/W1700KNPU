"""Byte-only controls. All snapshots, release pins and source text here are synthetic."""
import hashlib
import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from itertools import permutations
from pathlib import Path
from unittest.mock import patch

import preserved as p


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(x):
    return p.Identity(sha(x.code), sha(x.data), sha(x.runtime_data))


def put(rx, pc, raw):
    off = pc - p.BASE
    rx[off:off + len(raw)] = raw


def jal(pc, target, rd=0):
    d = (target - pc) % (1 << 21)
    word = (0x6F + rd * 128 + (d & 0x100000) * 2048 + (d & 0x7FE) * (1 << 20)
            + (d & 0x800) * 512 + (d & 0xFF000))
    return word.to_bytes(4, "little")


def change(x, pc, raw):
    rx = bytearray(x.rx)
    put(rx, pc, raw)
    return replace(x, code=bytes(rx), rx=bytes(rx))


def flip(x, pc):
    return change(x, pc, bytes([x.rx[pc - p.BASE] ^ 1]))


class PreservedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        size = p.WINDOW[1] - p.BASE
        selected = bytearray(b"\x01\x00" * (size // 2))
        put(selected, p.RX_ORDER[0], bytes.fromhex("0f00f00f 00c0 0f003003"))
        w27 = selected.copy()
        for i, (_, span) in enumerate(p._RECORD.inherited, start=3):
            put(w27, span.pc, bytes([i]) * span.size)
        for _, site, target in p.FILLS:
            put(w27, site, jal(site, target))
        w28 = w27.copy()
        start = p.WINDOW[0]
        emitted = ((start + 0x10, b"\x13\x00\x00\x00" * 6), (start + 0x80, b"\x82\x80" * 8))
        targets = tuple(start + 0x10 + 4 * i for i in range(6))
        for loc, content in emitted:
            put(w28, loc, content)
        for (_, site), dest in zip(p.HOOKS, targets):
            put(w28, site, jal(site, dest))

        cls.roles = {
            name: p.Loaded(bytes(rx), f"synthetic package {name}".encode(), bytes(rx),
                           f"synthetic runtime {name}".encode())
            for name, rx in zip(("selected", "w27", "w28"), (selected, w27, w28))
        }
        cls.lock = b"synthetic common source lock\n"
        inherited = tuple((name, replace(s, sha256=sha(w27[s.pc - p.BASE:s.pc - p.BASE + s.size])))
                          for name, s in p._RECORD.inherited)
        cls.record = p._Recorded(identity(cls.roles["selected"]), identity(cls.roles["w27"]),
                                 sha(cls.lock), inherited)
        cls.pin = p.W28Trust(identity(cls.roles["w28"]), targets,
                             tuple(p.Section(loc, len(content), sha(content)) for loc, content in emitted))

    def check(self, *, record=None, pin=None, lock=None, **overrides):
        with patch.object(p, "_RECORD", self.record if record is None else record):
            return p.verify(**(self.roles | overrides), source_lock=self.lock if lock is None else lock,
                            pin=self.pin if pin is None else pin)

    def redigested_child(self, child):
        return self.check(w28=child, pin=replace(self.pin, identity=identity(child)))

    def pin_doc(self):
        return {**asdict(self.pin.identity),
                "routes": {name: pc for (name, _), pc in zip(p.HOOKS, self.pin.targets)},
                "sections": [{"pc": s.pc, "bytes": s.size, "sha256": s.sha256} for s in self.pin.sections]}

    def test_good_and_delta_accounting(self):
        report = self.check()
        old, new = self.roles["w27"].rx, self.roles["w28"].rx
        for (lo, hi), count in ((p.LEAF, report.standalone_changed), (p.BUILDER, report.builder_changed)):
            self.assertEqual(count, sum(old[i] != new[i] for i in range(lo - p.BASE, hi - p.BASE)))
        self.assertGreaterEqual(report.builder_changed, 5)
        self.assertLessEqual(report.builder_changed, 20)
        self.assertEqual(report.emitted_changed, 28)
        self.assertEqual(sum(asdict(report).values()), sum(x != y for x, y in zip(old, new)))

    def test_mixed_generations_both_directions(self):
        for expected, other in permutations(self.roles, 2):
            old, foreign = self.roles[expected], self.roles[other]
            variants = ((replace(old, data=foreign.data), " DATA: SHA-256"),
                        (replace(old, runtime_data=foreign.runtime_data), " runtime DATA: SHA-256"),
                        (replace(old, rx=foreign.rx), "copied RX does not equal requested CODE"),
                        (replace(old, code=foreign.code, rx=foreign.rx), "copied CODE: SHA-256"))
            for mixed, error in variants:
                with self.subTest(expected=expected, other=other, check=error):
                    with self.assertRaisesRegex(p.VerificationError, error):
                        self.check(**{expected: mixed})

    def test_source_lock_requires_bytes_not_a_claim(self):
        for bad in (self.lock + b"!", self.record.lock.encode(), b""):
            with self.assertRaisesRegex(p.VerificationError, "source lock"):
                self.check(lock=bad)

    def test_rx_exact_even_with_a_redigested_child(self):
        # Different compressed SW operands, still a syntactically valid SW.
        child = change(self.roles["w28"], p.RX_ORDER[1], b"\x04\xc0")
        with self.assertRaisesRegex(p.VerificationError, "RX ordering bytes differ"):
            self.redigested_child(child)

    def test_rx_equality_is_not_enough(self):
        for pc, insn, error in ((p.RX_ORDER[0], b"\x0f\x10\x00\x00", "fence"),  # FENCE.I
                                (p.RX_ORDER[1], b"\x01\x00", "owner-store"),
                                (p.RX_ORDER[2], b"\x0f\x00\x00\x00", "fence")):  # empty masks
            selected, w27, w28 = (change(x, pc, insn) for x in self.roles.values())
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(p.VerificationError, "RX ordering " + error):
                self.check(selected=selected, w27=w27, w28=w28,
                           record=replace(self.record, selected=identity(selected), w27=identity(w27)),
                           pin=replace(self.pin, identity=identity(w28)))

    def test_all_three_w26_targets(self):
        for name, site, dest in p.FILLS:
            child = change(self.roles["w28"], site, jal(site, dest + 2))
            with self.subTest(loop=name), self.assertRaisesRegex(p.VerificationError, "wrong fill target"):
                self.redigested_child(child)

    def test_inherited_spans_use_independent_pins(self):
        for name, span in self.record.inherited:
            # W27 and W28 agree, with fresh whole-image hashes, but neither
            # agrees with the inherited bytes. For fills, keep target intact.
            dest = next((target for _, site, target in p.FILLS if site == span.pc), None)
            w27, w28 = (flip(self.roles[role], span.pc) if dest is None
                        else change(self.roles[role], span.pc, jal(span.pc, dest, rd=1))
                        for role in ("w27", "w28"))
            with self.subTest(section=name), self.assertRaisesRegex(p.VerificationError, re.escape(name)):
                self.check(w27=w27, w28=w28, record=replace(self.record, w27=identity(w27)),
                           pin=replace(self.pin, identity=identity(w28)))

    def test_no_deltas_in_native_or_bypassed_bytes_or_window_slack(self):
        for pc in (0x84004B96, p.LEAF[0] + 4, p.LEAF[1], 0x84004D5A,
                   p.BUILDER[0], 0x84004EC8, 0x84004EDE, 0x84004F2A, 0x84004F48,
                   p.WINDOW[0], p.WINDOW[1] - 1):
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(p.VerificationError, f"unexpected W28 delta at {pc:#010x}"):
                self.redigested_child(flip(self.roles["w28"], pc))

    def test_named_w28_targets_and_no_link_register(self):
        for i, (name, pc) in enumerate(p.HOOKS):
            wrong = self.pin.targets[(i + 1) % len(p.HOOKS)]  # another emitted route is not enough
            with self.subTest(hook=name), self.assertRaisesRegex(p.VerificationError, "wrong route target"):
                self.redigested_child(change(self.roles["w28"], pc, jal(pc, wrong)))
        _, pc = p.HOOKS[0]
        with self.assertRaisesRegex(p.VerificationError, "expected JAL x0"):
            self.redigested_child(change(self.roles["w28"], pc, jal(pc, self.pin.targets[0], rd=1)))

    def test_emitted_section_and_equal_code_extent(self):
        child = self.roles["w28"]
        with self.assertRaisesRegex(p.VerificationError, "emitted section .*SHA-256"):
            self.redigested_child(flip(child, self.pin.sections[-1].pc))
        with self.assertRaisesRegex(p.VerificationError, "CODE length changed"):
            self.redigested_child(replace(child, code=child.code[:-1], rx=child.rx[:-1]))
        selected = replace(self.roles["selected"], code=b"\x01\x00", rx=b"\x01\x00")
        with self.assertRaisesRegex(p.VerificationError, "selected: truncated"):
            self.check(selected=selected, record=replace(self.record, selected=identity(selected)))

    def test_strict_bounded_w28_pin(self):
        doc = self.pin_doc()
        self.assertEqual(p.parse_w28_trust(json.dumps(doc).encode()), self.pin)
        with self.assertRaisesRegex(p.VerificationError, "duplicate JSON key"):
            p.parse_w28_trust(b'{"code": "a", "code": "b"}')
        with self.assertRaisesRegex(p.VerificationError, "W28 trust JSON"):
            p.parse_w28_trust(b" " * (p.MAX_TRUST + 1))
        first = self.pin.sections[0]
        with self.assertRaisesRegex(p.VerificationError, "overlapping"):
            self.check(pin=replace(self.pin, sections=self.pin.sections + (first,)))
        with self.assertRaisesRegex(p.VerificationError, "outside window"):
            self.check(pin=replace(self.pin, sections=(replace(first, pc=p.WINDOW[1] - 2),)))
        doc["routes"][p.HOOKS[0][0]] = True
        with self.assertRaisesRegex(p.VerificationError, "invalid or duplicate route target"):
            p.parse_w28_trust(json.dumps(doc).encode())

    def test_optional_w26_source_bytes(self):
        raw = (b"fake assembly", b"fake C", b"fake linker script")
        pins = tuple((name, sha(b)) for (name, _), b in zip(p._W26_SOURCES, raw))
        with patch.object(p, "_W26_SOURCES", pins):
            p.verify_w26_sources(*raw)
            with self.assertRaisesRegex(p.VerificationError, r"fill\.c: SHA-256"):
                p.verify_w26_sources(raw[0], raw[1] + b"\n", raw[2])

    def test_file_entry_point_with_synthetic_local_files(self):
        with tempfile.TemporaryDirectory() as temp:
            def file(name, content):
                path = Path(temp, name)
                path.write_bytes(content)
                return str(path)

            cli = ["--source-lock", file("lock", self.lock),
                   "--w28-trust", file("pin.json", json.dumps(self.pin_doc()).encode())]
            for role, loaded in self.roles.items():
                cli.extend(["--" + role, *(file(f"{role}.{key}", raw) for key, raw in asdict(loaded).items())])
            out, err = io.StringIO(), io.StringIO()
            with patch.object(p, "_RECORD", self.record), redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(p.main(cli), 0)
                self.assertEqual(json.loads(out.getvalue())["status"], "verified snapshots")
                file("w28.rx", self.roles["w27"].rx)
                self.assertEqual(p.main(cli), 1)
                self.assertIn("W28: copied RX does not equal requested CODE", err.getvalue())


if __name__ == "__main__":
    unittest.main()
