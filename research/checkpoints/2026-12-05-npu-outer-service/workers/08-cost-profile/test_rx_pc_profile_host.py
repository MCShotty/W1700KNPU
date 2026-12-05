"""Test the adapter's hook and linking checks without canonical host dependencies."""
import json
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import host_adapter as h

BASE, CALLER = 0x84000000, 0x1000
C, W = bytes.fromhex("0100"), bytes.fromhex("13000000")


def fake_host(*, wrong_counter=False, wrong_width=False, returned=True):
    """In-memory linked layout and a scripted CPU hook double, not emulation."""
    def digest(data):
        return sha256(data).hexdigest()

    def put(code, pc, data):
        code[pc - BASE:pc - BASE + len(data)] = data

    def section(code, pc, size):
        return dict(pc=pc, bytes=size, sha256=digest(code[pc - BASE:pc - BASE + size]))

    def linked_sections(sections):
        return [dict(name=n, start=s["pc"], end=s["pc"] + s["bytes"], sha256=s["sha256"])
                for n, s in sections.items()]

    p = bytearray(C * ((h.LIMIT - BASE) // 2))
    put(p, h.PUBLIC, W)
    put(p, h.POP, h.CSR)
    put(p, h.FORWARD, C + W)
    put(p, h.PUBLISH, W + C)
    c = bytearray(p)
    put(c, h.PUBLIC, bytes.fromhex("6f000000"))
    put(c, h.DISPATCH, W * 5)
    put(c, h.BODY, C + W + C)
    images = dict(parent=(bytes(p), b""), child=(bytes(c), b""))
    outer_sections = {n: section(c, a, z) for n, a, z in (
        (".outer_entry", h.PUBLIC, 4), (".outer_dispatch", h.DISPATCH, 20), (".outer_text", h.BODY, 8),
    )}
    forward_sections = {n: section(p, a, z) for n, a, z in (
        (".forward_call", 0x84009EB6, 4), (".forward_text", h.FORWARD, 516),
        (".forward_constants", h.FORWARD + 520, 8),
    )}
    pop = linked_sections({"pop": section(p, h.POP, h.POP_END - h.POP)})[0]
    publisher_sections = {".band_publish": section(p, h.PUBLISH, 48)}
    outer_elf, fwd_elf, pub_elf = (digest(n) for n in (b"outer", b"forward", b"publish"))
    p_sha = digest(p)
    w24 = dict(code=digest(c), parent_code=p_sha, sections=outer_sections, elf=outer_elf)
    w23 = dict(code=p_sha, elf=fwd_elf, function_bytes=514, sections=forward_sections)
    ghidra = {
        label: dict(pc=s["pc"], bytes=s["bytes"], section_sha=s["sha256"])
        for label, s in zip(("w24_public_rx", "w24_dispatch", "w24_rx_service"), outer_sections.values())
    }
    w23_link = dict(composition={"baseline": {"original_pop": pop}, "stages": [
        dict(stage="publication", candidate={"elf": pub_elf}, sections=linked_sections(publisher_sections)),
        dict(stage="full", candidate={"code": p_sha, "elf": fwd_elf}, sections=linked_sections(forward_sections)),
    ]}, ghidra={"w23_band_forward": dict(pc=h.FORWARD, bytes=514, elf=fwd_elf),
                "w23_band_publish": dict(pc=h.PUBLISH, bytes=48, elf=pub_elf)})
    here, w23_dir = Path("fixture/w24"), Path("fixture/w23")
    receipts = {here / "PAIR.json": {"build": w24}, here / "LINKED.json": {"elf": outer_elf, "ghidra": ghidra},
                w23_dir / "FULL_PAIR.json": {"build": w23}, w23_dir / "LINKED.json": w23_link}
    project = SimpleNamespace(BASE=BASE, HERE=here, W23=w23_dir, get=receipts.__getitem__, views=lambda: images)
    runs = []

    class Runtime:
        def __init__(self, code, integrated, case, initial, size):
            runs.append((case.name, integrated, code is images["child" if integrated else "parent"][0], size))
            self.error = self.result = self.outer_call = None
            self.csr_resume = False
            self.profile = Counter()
            caller = [("caller", CALLER, 4), ("caller", CALLER + 4, 4)]
            if integrated:
                head = [("selector", pc, 4) for pc in (h.PUBLIC, h.DISPATCH, h.DISPATCH + 4, h.DISPATCH + 8)]
                head += [("outer", h.BODY, 2)]
                tail = [("outer", h.BODY + 2, 4), ("outer", h.BODY + 6, 2)]
            else:
                head = [("outer", h.PUBLIC, 4), ("outer", h.PUBLIC + 4, 2)]
                tail = [("outer", h.PUBLIC + 6, 2)]
            if case.name == "delay-empty":
                work = [("empty-delay", h.DIAG, 2), ("empty-delay", h.DIAG + 2, 2)] * 3
            else:
                n = {"one-r0": 1, "mixed-eight": 8, "empty-on-eighth": 7}[case.name]
                work = [("pop", h.POP, 4), ("pop", h.POP + 4, 2),
                        ("forward", h.FORWARD, 4 if wrong_width else 2), ("forward", h.FORWARD + 2, 4)] * n
                work += [("publish", h.PUBLISH, 4)]
            self.script = caller + head + work + tail
            if returned:
                self.script += [("stop", CALLER + 8, 4)]

        def code(self, vm, pc, size, user_data):
            if pc == CALLER + 8:
                self.result = 0
                return
            if pc == h.PUBLIC:
                self.outer_call = object()
            self.profile[self.role, size] += 1

        def run(self):
            for self.role, pc, width in self.script:
                self.code(None, pc, width, None)
            if wrong_counter:
                self.profile["pop", 4] -= 1
                self.profile["forward", 4] += 1   # same total and width, wrong owner
            return self

    cases = {n: SimpleNamespace(name=n, fixture=SimpleNamespace(ring=0)) for n in h.CASES}
    module = SimpleNamespace(p=project, ins=SimpleNamespace(CALLER=CALLER), Runtime=Runtime,
                             f=SimpleNamespace(HART=2), scenes=lambda: cases, setup=lambda case: None)
    return module, images, w24, w23, runs


class HostAdapterTests(unittest.TestCase):
    def test_capture_uses_each_side_bound_body_and_skips_caller(self):
        host, _, _, _, runs = fake_host()
        with patch.dict(sys.modules, {"outer_run": host}):
            summary = h.actual_inputs()
        self.assertEqual(runs, [(n, side, True, 8) for n in h.CASES for side in (False, True)])
        self.assertTrue(summary["passed"])
        self.assertEqual(set(summary["cases"]), set(h.CASES))
        self.assertEqual(summary["bindings"]["parent"]["body"]["bytes"], h.NATIVE_END - h.PUBLIC)
        self.assertEqual(summary["bindings"]["child"]["body"]["pc"], hex(h.BODY))
        self.assertEqual(summary["bindings"]["helper_bodies"]["forward"]["bytes"], 514)  # not padded section
        self.assertFalse(summary["bindings"]["links"]["outer"]["elf_file_verified"])
        one = summary["cases"]["one-r0"]
        self.assertEqual(one["parent"]["by_role"]["outer"], {"2": 2, "4": 1, "total": 3})
        self.assertEqual(one["child"]["by_role"]["selector"], {"2": 0, "4": 4, "total": 4})
        self.assertEqual(one["child"]["outer_exclusive"]["total"], 7)
        self.assertEqual(one["child"]["inclusive"]["total"], 12)
        self.assertEqual(one["mhartid_visits"], {"parent": 1, "child": 1})
        delay = summary["cases"]["delay-empty"]["child"]["by_role"]
        self.assertEqual(delay["empty-delay"], {"2": 6, "4": 0, "total": 6})
        self.assertEqual(delay["pop"]["total"], 0)
        self.assertEqual(json.loads(json.dumps(summary)), summary)

    def test_no_return_width_mismatch_and_same_total_role_mismatch(self):
        for options, message in (({"returned": False}, "no verified outer return"),
                                 ({"wrong_width": True}, "observed width"),
                                 ({"wrong_counter": True}, "pop/4")):
            host, *_ = fake_host(**options)
            with self.subTest(options=options), patch.dict(sys.modules, {"outer_run": host}):
                with self.assertRaisesRegex(ValueError, message):
                    h.actual_inputs()

    def test_link_binding_checked_before_capture(self):
        host, images, w24, _, runs = fake_host()
        altered = bytearray(images["child"][0])
        altered[h.BODY - BASE] ^= 4
        images["child"] = (bytes(altered), b"")
        w24["code"] = sha256(altered).hexdigest()  # matching CODE digest alone not sufficient
        with patch.dict(sys.modules, {"outer_run": host}):
            with self.assertRaisesRegex(ValueError, r"linked section \.outer_text"):
                h.actual_inputs()
        self.assertFalse(runs)

    def test_bad_linked_helper_size_and_elf_pin(self):
        host, _, _, w23, runs = fake_host()
        with patch.dict(sys.modules, {"outer_run": host}):
            with self.assertRaisesRegex(ValueError, "linked ELF SHA-256"):
                h.actual_inputs(outer_elf=b"wrong ELF identity")
            w23["function_bytes"] = 516
            with self.assertRaisesRegex(ValueError, "helper extent for w23_band_forward"):
                h.actual_inputs()
        self.assertFalse(runs)


if __name__ == "__main__":
    unittest.main()
