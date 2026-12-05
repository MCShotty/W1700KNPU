"""Synthetic record and file checks. No real frames, firmware, or kernel run."""

from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

import provider


# Independent constants for the fixture's assertions, not read from the checker.
BASE = 0x84000000
SIX = (
    (18, 0xff88, 20, 1, 0x8400dcc0, 0x8400ff94),
    (32, 0xfb84, 48, 4, 0x8400e30e, 0x8400fbaa),
    (8, 0xfebe, 18, 4, 0x8400dbbe, 0x8400fec8),
    (23, 0xfb2e, 18, 4, 0x8400e2bc, 0x8400fb38),
    (7, 0xfeac, 18, 4, 0x8400dc0e, 0x8400feb6),
    (12, 0xff0c, 20, 1, 0x8400dace, 0x8400ff18),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def doc(obj):
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def elf(text, module):
    """Only enough file structure to exercise the offline section reader."""
    if module:
        hdr, shdr = "<16sHHIQQQIHHHHHH", "<IIQQQQIIQQ"
        cls, kind, machine = 2, 1, 183
    else:
        hdr, shdr = "<16sHHIIIIIHHHHHH", "<IIIIIIIIII"
        cls, kind, machine = 1, 2, 243
    ident = b"\x7fELF" + bytes((cls, 1, 1)) + bytes(9)
    size, shsize = struct.calcsize(hdr), struct.calcsize(shdr)
    shoff = (size + len(text) + 7) & ~7
    head = struct.pack(hdr, ident, kind, machine, 1, 0, 0, shoff, 0, size, 0, 0, shsize, 2, 0)
    section = struct.pack(shdr, 0, 1, 6, 0, size, len(text), 0, 0, 4, 0)
    return head + text + bytes(shoff - size - len(text)) + bytes(shsize) + section


def wire(data):
    return {"wire_len": len(data), "wire_hex": data.hex()}


class Sample:
    def __init__(self, paired=False):
        mode = "host-plus-replay" if paired else "host-only"
        nop = 0xd503201f
        self.files = {
            "mt76_module": elf(struct.pack("<4I", nop, 0xd63f0100, nop, nop), True),
            "airoha_module": elf(struct.pack("<4I", nop, nop, 0xd65f03c0, nop), True),
        }
        c = 0xffff000000012000
        p = c + 0x10000
        self.pins = {
            "schema": "w29-init-memory-pins/1", "mode": mode,
            "host": {"recording": "host-demo", "thread": "demo-task", "call_pc": c + 4,
                     "ret_pc": p + 8, "result": None, "irq_enabled": True, "doorbell": 41, "v2_seq": 3,
                     "caller": {"section": 1, "base": c, "start": 0, "end": 16},
                     "provider": {"section": 1, "base": p, "start": 4, "end": 16}},
            "steps": [],
        }
        self.events = [
            dict(event="caller.call", caller="mt76_npu_init", callee="init_memory", pc=c + 4,
                 target=p + 4, lr=c + 8, irq_enabled=True),
            dict(event="provider.enter", pc=p + 4, lr=c + 8, irq_enabled=True),
        ]
        replays = []
        for i, (id_, offset, _, width, inner, lr) in enumerate(SIX, 1):
            request, reply = b"test-record" + bytes((i,)), b"" if i == 3 else b"\xa5"
            join = f"receipt-{i}"
            before, during = i != 5, i % 2 == 0
            self.pins["steps"].append(dict(id=id_, join=join, request_hex=request.hex(),
                                          reply_hex=reply.hex(), irq_before=before, irq_wait=during))
            step = dict(step=i, id=id_, join=join)
            self.events.extend([
                dict(event="transport.send", op="SET", request=wire(request), irq_enabled=before,
                     doorbell=40 + i, v2_seq=3, **step),
                dict(event="wait.enter", irq_enabled=before, **step),
                dict(event="wait.response", response=wire(reply), irq_enabled=during, **step),
                dict(event="wait.leave", irq_enabled=before, **step),
                dict(event="transport.return", status=0, request=wire(request), irq_enabled=before,
                     doorbell=41 + i, v2_seq=3, **step),
            ])
            replays.append(dict(op="SET", request_before=wire(request), request_after=wire(request),
                                reader=dict(before_hex=request.hex(), after_hex=request.hex(), offset=8,
                                            width=width, value=0x6f if width == 1 else 0x64646f + (i << 24) + 0x0e00),
                                native=dict(wrapper_pc=BASE + offset, inner_pc=inner, lr=lr,
                                            transfer="txcheck-no-link-tail" if i == 2 else "native-call"),
                                response=wire(reply), **step))
        self.events.extend([
            dict(event="provider.return", pc=p + 8, target=c + 8, lr=c + 8, result=None, irq_enabled=True),
            dict(event="caller.resume", pc=c + 8, irq_enabled=True),
        ])
        for n, e in enumerate(self.events):
            e.update(n=n, thread="demo-task")
        host = dict(origin="compiled-linux-aarch64", recording="host-demo", events=self.events)
        self.capture = dict(schema="w29-init-memory-capture/1", mode=mode, host=host, replay=None)
        if paired:
            self.add_raw_files()
            self.capture["replay"] = dict(origin="offline-replay", recording="replay-demo",
                                          host_recording="host-demo", steps=replays,
                                          raw_code=dict(role="child_code", base=BASE))
        self.reseal()

    def add_raw_files(self):
        parent = bytearray(0x5c820)
        for j, (_, start, span, _, _, _) in enumerate(SIX):
            parent[start:start + span] = bytes((65 + j,)) * span
        child = parent.copy()
        for id_, start, _, _, _, _ in SIX:
            if id_ == 32:
                child[0xfba4:0xfbaa] = b"zzzzzz"
            else:
                child[start:start + 4] = b"zzzz"
        child[0x5c000] = 0x5a
        self.files.update(parent_code=bytes(parent), child_code=bytes(child), shipping_code=b"comparator fixture")
        views = {}
        for role, raw in (("candidate_elf", child), ("stock_elf", parent)):
            text = bytearray(b"padding!")
            views[role] = []
            for _, start, span, _, _, _ in SIX:
                views[role].append(dict(section=1, offset=len(text)))
                text.extend(raw[start:start + span])
                text.extend(b"..")
            self.files[role] = elf(bytes(text), False)
        self.pins["replay"] = dict(recording="replay-demo", wrapper_views=views)

    def reseal(self):
        self.pins["sha256"] = {role: sha(data) for role, data in self.files.items()}
        self.capture["host"]["modules"] = {role: self.pins["sha256"][role]
                                             for role in ("mt76_module", "airoha_module")}
        self.pin_digest = sha(doc(self.pins))
        self.capture["pins_sha256"] = self.pin_digest
        if self.capture["replay"] is not None:
            self.capture["replay"]["raw_code"]["sha256"] = self.pins["sha256"]["child_code"]

    def check(self, capture_bytes=None, pins_bytes=None):
        return provider.verify(doc(self.capture) if capture_bytes is None else capture_bytes,
                               doc(self.pins) if pins_bytes is None else pins_bytes,
                               self.pin_digest, self.files)

    def paired_checks(self):
        # Synthetic parent has no preimage of s1's digest. Exercise the same
        # consistency checks separately; the public verifier must reject it.
        provider._check_pins(self.pins)
        return provider._check_records(self.pins, self.pin_digest, self.capture, self.files)


class ProviderTests(unittest.TestCase):
    def test_host_only_and_older_summary(self):
        report = Sample().check()
        self.assertEqual(report["verdict"], "consistent-recorded-host-only")
        self.assertEqual(report["host_response_joins"], 6)
        self.assertIsNone(report["offline_response_joins"])
        old = report["older_summary"]
        self.assertEqual(old["policy"], "context only; no provenance inherited")
        self.assertEqual(set(old["tx6"]["agrees"]),
                         {"caller", "callee", "steps", "wire_len", "doorbell_advanced", "v2_advanced"})
        self.assertEqual(old["tx6"]["differs"], [])
        self.assertIn("wait and IRQ samples", old["tx6"]["not_compared"])
        self.assertIn("helper", old["tx5p1"]["kind"])
        self.assertIn("not producer identity", old["w28"]["wait_limit"])

    def test_paired_core_and_public_parent_gate(self):
        f = Sample(paired=True)
        report = f.paired_checks()
        self.assertEqual(report["verdict"], "consistent-recorded-host-and-offline-replay")
        self.assertEqual(report["offline_response_joins"], 6)
        with self.assertRaisesRegex(provider.Invalid, "direct W28 parent SHA-256"):
            f.check()

    def test_host_call_return_and_nesting(self):
        for n, field, value in ((0, "target", 4), (1, "lr", 4), (3, "thread", "another-task"),
                                (32, "target", 4), (32, "result", 0), (33, "pc", 4)):
            with self.subTest(n=n, field=field):
                f = Sample()
                f.events[n][field] = value
                with self.assertRaisesRegex(provider.Invalid, rf"events\[{n}\]\.{field}"):
                    f.check()
        f = Sample()
        f.pins["host"]["call_pc"] -= 4  # Still within text, but not the BLR.
        f.reseal()
        with self.assertRaisesRegex(provider.Invalid, "not an AArch64 BL or BLR"):
            f.check()

    def test_legacy_counters_and_exact_transport_schema(self):
        cases = ((2, "id", 32), (2, "step", True), (2, "op", "GET"), (2, "endpoint", "extra"),
                 (2, "request", {"wire_len": 12, "wire_hex": "00"}),
                 (2, "request", {"wire_len": 11, "wire_hex": (b"test-record" + b"\x01").hex()}),
                 (6, "v2_seq", 4), (6, "doorbell", 41), (6, "status", False),
                 (7, "doorbell", 41), (7, "join", "receipt-1"))
        for n, field, value in cases:
            with self.subTest(n=n, field=field):
                f = Sample()
                f.events[n][field] = value
                with self.assertRaisesRegex(provider.Invalid, rf"events\[{n}\]"):
                    f.check()
        f = Sample()
        f.events.insert(32, f.events[2].copy())
        with self.assertRaisesRegex(provider.Invalid, "array of 34 items"):
            f.check()
        f = Sample()
        f.pins["steps"][1]["join"] = "receipt-1"
        f.reseal()
        with self.assertRaisesRegex(provider.Invalid, "not unique"):
            f.check()

    def test_wait_is_scoped_not_delivery_evidence(self):
        f = Sample()
        f.events[4], f.events[5] = f.events[5], f.events[4]
        f.events[4]["n"], f.events[5]["n"] = 4, 5
        with self.assertRaisesRegex(provider.Invalid, r"events\[4\]"):
            f.check()
        for n, field, value in ((4, "join", "receipt-2"), (4, "real_irq_delivered", True),
                                (4, "response", {"wire_len": 2, "wire_hex": "a5"}),
                                (5, "irq_enabled", False)):
            with self.subTest(n=n, field=field):
                f = Sample()
                f.events[n][field] = value
                with self.assertRaisesRegex(provider.Invalid, rf"events\[{n}\]"):
                    f.check()

    def test_request_snapshots_and_replay_joins(self):
        f = Sample()
        f.events[6]["request"]["wire_hex"] = "00" * 12
        with self.assertRaisesRegex(provider.Invalid, r"events\[6\]\.request\.wire_hex"):
            f.check()
        for field, value in (("join", "receipt-1"), ("request_after", wire(b"\0" * 12)),
                             ("response", wire(b"\xa6"))):
            with self.subTest(field=field):
                f = Sample(paired=True)
                f.capture["replay"]["steps"][1][field] = value
                with self.assertRaisesRegex(provider.Invalid, rf"steps\[1\]\.{field}"):
                    f.paired_checks()
        for field, edit in (("reader", {"after_hex": "00" * 12}), ("native", {"transfer": "native-call"}),
                            ("native", {"lr": 0x8400fba4})):
            with self.subTest(edit=edit):
                f = Sample(paired=True)
                f.capture["replay"]["steps"][1][field].update(edit)
                with self.assertRaisesRegex(provider.Invalid, rf"steps\[1\]\.{field}"):
                    f.paired_checks()

    def test_raw_code_and_elf_identities_are_distinct_checks(self):
        f = Sample()
        wrong_machine = bytearray(f.files["mt76_module"])
        struct.pack_into("<H", wrong_machine, 18, 243)
        f.files["mt76_module"] = bytes(wrong_machine)
        with self.assertRaisesRegex(provider.Invalid, r"mt76_module\.sha256"):
            f.check()
        f.reseal()
        with self.assertRaisesRegex(provider.Invalid, "wrong ELF type/machine"):
            f.check()
        f = Sample(paired=True)
        f.files["parent_code"], f.files["shipping_code"] = f.files["shipping_code"], f.files["parent_code"]
        with self.assertRaisesRegex(provider.Invalid, r"parent_code\.sha256"):
            f.paired_checks()
        f = Sample(paired=True)
        f.capture["replay"]["raw_code"]["sha256"] = f.pins["sha256"]["candidate_elf"]
        with self.assertRaisesRegex(provider.Invalid, r"raw_code\.sha256"):
            f.paired_checks()
        f = Sample(paired=True)
        f.pins["replay"]["wrapper_views"]["stock_elf"][0]["offset"] += 2
        f.reseal()
        with self.assertRaisesRegex(provider.Invalid, "stock_elf: wrapper 18 does not match"):
            f.paired_checks()

    def test_no_widened_code_edits(self):
        for offset in (0xfba0, 0xfba3, 0xfbaa, 0x5c800):
            with self.subTest(offset=offset):
                f = Sample(paired=True)
                child = bytearray(f.files["child_code"])
                child[offset] ^= 0xff
                f.files["child_code"] = bytes(child)
                f.reseal()
                with self.assertRaisesRegex(provider.Invalid, "child_code: a byte changed"):
                    f.paired_checks()

    def test_no_fallback_or_ambiguous_json(self):
        f = Sample(paired=True)
        f.capture["replay"] = None
        with self.assertRaisesRegex(provider.Invalid, r"capture\.replay: wrong type"):
            f.paired_checks()
        f = Sample(paired=True)
        f.capture["replay"]["origin"] = "continuous"
        with self.assertRaisesRegex(provider.Invalid, r"capture\.replay\.origin"):
            f.paired_checks()
        f = Sample()
        with self.assertRaisesRegex(provider.Invalid, "pins file SHA-256"):
            f.check(pins_bytes=doc(f.pins) + b" ")
        for raw, why in ((b'{"schema": 0, "schema": 1}', "duplicate JSON member"),
                         (b'{"steps": 6.0}', "non-integer JSON number"),
                         (b'{"checkpoint": "tx6", "wire_len": 12, "steps": 6}', "capture:")):
            with self.subTest(why=why), self.assertRaisesRegex(provider.Invalid, why):
                f.check(capture_bytes=raw)

    def test_cli_reports_without_changing_inputs(self):
        f = Sample()
        files = dict(f.files, pins=doc(f.pins), capture=doc(f.capture))
        with TemporaryDirectory() as root, redirect_stdout(io.StringIO()) as out:
            args = ["--pins-sha256", f.pin_digest]
            for name, data in files.items():
                path = Path(root) / name
                path.write_bytes(data)
                args.extend(("--" + name.replace("_", "-"), str(path)))
            self.assertEqual(provider.main(args), 0)
            self.assertEqual(json.loads(out.getvalue())["host_response_joins"], 6)
            self.assertEqual({p.name: p.read_bytes() for p in Path(root).iterdir()}, files)


if __name__ == "__main__":
    unittest.main()
