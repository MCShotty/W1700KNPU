"""Pure text fixtures. No firmware image, execution fixture, or device."""

import json
import unittest

import w25_callers as w


def listing(entry, rows, preamble="decompiled=true"):
    return (f"FUNCTION FUN_ram_{entry:08x} @ ram:{entry:08x}\n{preamble}\nASSEMBLY\n"
            + "\n".join(f"ram:{pc:08x} {text}" for pc, text in rows) + "\n")


def synthetic_scope(entry, end, sites):
    # Fill a scope with synthetic *text*, not with a reconstruction of firmware.
    pc, rows = entry, []
    while pc < end:
        if pc in sites:
            rows.append((pc, "jal ra,0x84004b96"))
            pc += 4
        else:
            rows.append((pc, "ret" if pc == end - 2 else "c.nop"))
            pc += 2
    return listing(entry, rows)


def receipts():
    # Minimal W24-shaped JSON. Addresses/links are from the receipts; digest
    # fields are inert stand-ins to test equality checks, not evidence hashes.
    rows = [
        ("native_pop_id", 2214955192, 2214955196, 2214611990),
        ("w23_band_forward", 2214955266, 2214955270, 2214949888),
        ("native_put_id", 2214955326, 2214955330, 2214611862),
        ("w23_band_publish", 2214955366, 2214955370, 2214949376),
        ("native_empty_diag", 2214955428, 2214955432, 2214640342),
        ("w23_band_publish", 2214955474, 2214955478, 2214949376),
    ]
    links = {"0x8400ed8e": "0x8400ed92", "0x8400edd8": "0x8400eddc"}
    byte = dict(sections={}, source_selectors=[0, 1], caller_links=dict(links), helper_counts={
        "native_pop_id": 1, "native_put_id": 1, "native_empty_diag": 1,
        "w23_band_publish": 2, "w23_band_forward": 1})
    static = dict(calls=[dict(helper=h, pc=p, link=l, target=t, form="jalr") for h, p, l, t in rows],
                  elf_sha256="2" * 64, normal_selectors=[0, 1], native_resume=2214632872,
                  parent={"caller_links": dict(links)})
    coverage = dict(physical=False, static_only="static only", caller_edges=2,
                    natural_selection_observed=False, production_selected=False,
                    worker_to_public_runtime_coverage=False)
    checks = dict(pair="1" * 64, physical=False, results=dict(bytes=byte, static=static, callers=coverage))
    linked = dict(pair="1" * 64, elf="2" * 64, physical=False, ghidra={})
    for section, symbol, pc, size, digest in (
        (".outer_entry", "w24_public_rx", 2214632868, 4, "3" * 64),
        (".outer_dispatch", "w24_dispatch", 2214955008, 20, "4" * 64),
        (".outer_text", "w24_rx_service", 2214955028, 490, "5" * 64),
    ):
        byte["sections"][section] = dict(pc=pc, bytes=size, sha256=digest, flags=6)
        linked["ghidra"][symbol] = dict(pc=pc, bytes=size, section_sha=digest)
    return checks, linked


class NativeTests(unittest.TestCase):
    def test_exact_rows_at_three_original_calls(self):
        # Instruction rows quoted from s2:265–268 and s3:377–379, 395–397,
        # in reduced, artificial FUNCTION envelopes (not whole listings).
        excerpts = [
            (0x84009F66, 0x84009F72, 0x84009F6C, 0x84009F70,
             [(0x84009F66, "slli a0,s0,0x10"), (0x84009F6A, "c.srli a0,0x10"),
              (0x84009F6C, "jal ra,0x84004b96"), (0x84009F70, "c.addi s2,0x1")]),
            (0x8400B306, 0x8400B30E, 0x8400B308, 0x8400B30C,
             [(0x8400B306, "c.swsp a5,0x28(sp)"), (0x8400B308, "jal ra,0x84004b96"),
              (0x8400B30C, "c.lwsp a5,0x28(sp)")]),
            (0x8400B340, 0x8400B34A, 0x8400B342, 0x8400B346,
             [(0x8400B340, "c.sw a2,0x6c(a5)"), (0x8400B342, "jal ra,0x84004b96"),
              (0x8400B346, "auipc t5,0xba8f7")]),
        ]
        for start, end, pc, link, rows in excerpts:
            with self.subTest(pc=hex(pc)):
                text = listing(start, rows)
                text = "\n".join(f"{i}: {s}" for i, s in enumerate(text.splitlines(), 1))
                r = w.scan_native(text, start, end)
                self.assertEqual(len(r["direct_id_put"]), 1)
                c = r["direct_id_put"][0]
                self.assertEqual((c["pc"], c["form"], c["width"], c["rd"], c["target"], c["link"]),
                                 (hex(pc), "jal", 4, 1, "0x84004b96", hex(link)))

    def test_compressed_and_no_link_and_non_abi(self):
        p = w.PUT - 0x20
        text = listing(p, [(p, "c.jal 0x84004b96"), (p + 2, "jal x0,0x84004b96"),
                           (p + 6, "c.j 0x84004b96"), (p + 8, "jal x5,0x84004b96")])
        r = w.scan_native(text, p, p + 12)
        call, = r["direct_id_put"]
        self.assertEqual((call["form"], call["width"], call["link"]), ("c.jal", 2, hex(p + 2)))
        other = r["other_literal_transfers_to_id_put"]
        self.assertEqual([(t["kind"], t["rd"], t["link"]) for t in other],
                         [("jump", 0, None), ("jump", 0, None), ("non-abi-link", 5, hex(p + 12))])

    def test_cfg_path_bypass_no_path_and_unknown(self):
        p = w.PUT - 0x20
        for op, expected, bypass in (
            (f"c.beqz a0,{p + 6:#010x}", "path", True),
            (f"c.j {p + 6:#010x}", "no-path", True),
            ("c.jr a0", "unknown", False),
        ):
            with self.subTest(op=op):
                text = listing(p, [(p, op), (p + 2, "jal x1,0x84004b96"), (p + 6, "ret")])
                r = w.scan_native(text, p, p + 8)
                call, = r["direct_id_put"]
                self.assertEqual(call["local_cfg"], expected)
                self.assertIs(call["return_path_bypassing_site"], bypass)

    def test_indirect_is_not_resolved_from_pseudocode(self):
        p = w.PUT - 0x20
        text = listing(p, [(p, "jalr ra,0x0(a5)"), (p + 4, "c.jalr a5"),
                           (p + 6, "jalr zero,0(ra)")],
                       preamble="FUN_ram_84004b96();\nram:84004b76 jal ra,0x84004b96")
        r = w.scan_native(text, p, p + 10)
        self.assertEqual(r["direct_id_put"], [])
        self.assertEqual([(n["target"], n["link"]) for n in r["indirect_rows"]],
                         [(None, hex(p + 4)), (None, hex(p + 6))])
        self.assertEqual(r["unresolved_cfg_exits"], [hex(p)])

    def test_reject_invalid_or_incomplete_listing(self):
        p = w.PUT - 0x20
        good = listing(p, [(p, "jal ra,0x84004b96"), (p + 4, "ret")])
        bad = [
            good.replace("ASSEMBLY\n", ""),
            good.replace("ASSEMBLY\n", "ASSEMBLY\nASSEMBLY\n"),
            good.replace("jal ra,0x84004b96", "jal ra,FUN_ram_84004b96"),
            good.replace("jal ra,0x84004b96", "jalr ra,0x84004b96"),
            good.replace("0x84004b96", "0x84004b97"),
            good.replace("0x84004b96", "0x88004b96"),
            good.replace("0x84004b96", "0x84004b96 # trailing junk"),
            good.replace("jal ra,0x84004b96", "tail 0x84004b96"),
            good.replace(f"ram:{p + 4:08x}", f"ram:{p + 2:08x}"),
            good.replace(f"ram:{p + 4:08x}", f"ram:{p:08x}"),
            good.replace(f"ram:{p + 4:08x}", f"ram:{p + 5:08x}"),
            good.replace(f"ram:{p + 4:08x} ret\n", ""),
            listing(p, [(p, f"beq a0,a1,{p + 2:#010x}"), (p + 4, "ret")]),
        ]
        for text in bad:
            with self.subTest(text=text), self.assertRaises(w.EvidenceError):
                w.scan_native(text, p, p + 6)


class W24Tests(unittest.TestCase):
    def test_report_keeps_calls_routes_and_coverage_separate(self):
        a, b = receipts()
        s2 = synthetic_scope(*w.NATIVE_SCOPES["s2"], {0x84009F6C})
        s3 = synthetic_scope(*w.NATIVE_SCOPES["s3"], {0x8400B308, 0x8400B342})
        r = w.report(s2, s3, json.dumps(a), json.dumps(b))
        self.assertEqual(len(r["native"]["s2"]["direct_id_put"]), 1)
        self.assertEqual(len(r["native"]["s3"]["direct_id_put"]), 2)
        e = r["w24"]["id_put"]
        self.assertEqual((e["pc"], e["width"], e["form"], e["link"], e["target"]),
                         ("0x8405893e", 4, "jalr", "0x84058942", "0x84004b96"))
        self.assertIsNone(e["rd"])
        self.assertIn("guard", e["local_cfg"])
        route = r["w24"]["entry_route"]
        self.assertEqual((route["public"], route["dispatch"], route["body"], route["reported_native_resume"]),
                         ("0x84009da4", "0x84058800", "0x84058814", "0x84009da8"))
        self.assertEqual(route["normal_selectors"], [0, 1])
        self.assertEqual(r["w24"]["incoming_worker_edges"], "static only")
        self.assertIs(r["w24"]["worker_to_public_runtime_coverage"], False)
        w25 = r["proposed_w25_redirect"]
        self.assertEqual((w25["at"], w25["target"], w25["link"], w25["installed"]),
                         ("0x84004baa", "0x84058c00", None, "unknown"))
        self.assertIn("no normal public ID-put invocation", r["runtime"]["public_id_put"])

    def test_reject_wrong_form_link_target_or_location(self):
        for mutation in (
            {"form": "jal"}, {"link": 2214955328}, {"target": 2214611864}, {"pc": "2214955326"},
            {"pc": 2214955026, "link": 2214955030},  # before C body
            {"pc": 2214955268, "link": 2214955272},  # overlaps the previous word
        ):
            with self.subTest(mutation=mutation), self.assertRaises(w.EvidenceError):
                a, b = receipts()
                a["results"]["static"]["calls"][2].update(mutation)
                w.parse_w24(json.dumps(a), json.dumps(b))

    def test_reject_mixed_or_malformed_receipts(self):
        for case in ("pair", "elf", "extent", "section hash", "caller link", "count", "boolean", "duplicate key"):
            a, b = receipts()
            if case == "pair":
                b["pair"] = "7" * 64
            elif case == "elf":
                b["elf"] = "7" * 64
            elif case == "extent":
                b["ghidra"]["w24_rx_service"]["bytes"] = 488
            elif case == "section hash":
                b["ghidra"]["w24_rx_service"]["section_sha"] = "7" * 64
            elif case == "caller link":
                a["results"]["bytes"]["caller_links"]["0x8400ed8e"] = "0x8400ed90"
            elif case == "count":
                a["results"]["bytes"]["helper_counts"]["native_put_id"] = True
            elif case == "boolean":
                a["results"]["callers"]["worker_to_public_runtime_coverage"] = 0
            text = json.dumps(a)
            if case == "duplicate key":
                text = '{"pair":"duplicate",' + text[1:]
            with self.subTest(case=case), self.assertRaises(w.EvidenceError):
                w.parse_w24(text, json.dumps(b))


if __name__ == "__main__":
    unittest.main()
