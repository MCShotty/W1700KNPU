"""Contract tests over receipt projections (not firmware or loader executions).

Run: python -B -m unittest -v test_source_coverage
Set W19_REPO_ROOT to also audit the actual catalogue with the same checker.
"""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import source_coverage as cov


P_CODE = "5dcbef257985527494e65fee8f727839fdb00af6018dbaa597d71259e82cedf2"
P_DATA = "bf3c48860d8f68c1f035a231bade0c02e5106b8f110be5267ea339b0ccf23d0d"
P_RUNTIME = "720f2d4df0e529b3274370e761ccbb1186edb80789525b509c144c78e2bb0b6b"
L_CODE = "27be42175bf845f0580f2897176a6b0712eed65ff91200ee1f42e5ec44ee701c"
L_DATA = "3ce199e557fa135875b30ac5b0ad180ca5313b06dfbb0b09d3aa6f02e66cc6f2"
L_RUNTIME = "ed315171418a8772860cd7d8008d70d8ed8dad32a707b2e8c710da14e0aa67cd"
INGRESS = "e94493934094fb8fd7299f89cab5212c99bac9e625c5d6b8bf748bc45de2f70f"
EVENTS = "632537db6d9a9530274626b4f69efdc7593fa16a04cb5cc8c4f72d9598dcba43"
P_PAIR = "4d9762441e594aa7d3c132d756f918c76ff25eddc0db38567c95eb5e92105bda"
SECTION = "9c1a7a421570cbc0aad22843a6ad07daea343e1a4d3927ac368181188148a2d0"
HEADER = "6119dc9e942a343b8accb7e30e6a847d3fecd8b12cc7b376228066c1e39b2baa"


def pre(code, runtime):
    return {"code": {"base": 2214592512, "bytes": 1099244, "sha256": code},
            "runtime_data": {"base": 1049624576, "bytes": 25728, "sha256": runtime}}


def pair_and_isolated():
    # Independent literal PCs/sizes from s3 and s5; 234 applies ONLY to isolated tables.
    build = dict(code=L_CODE, raw_data=L_DATA, parent_code=P_CODE, parent_data=P_DATA, header=HEADER,
                 elf="afd260e8960bd2658d98737f66ceb1fde1d8c67996dc305bd17c46576c6b729b",
                 leaf="7a9bdb2a9357d237e769688c475a81fa7e1ab5538962a3f481eebdfea050974a",
                 prefix="434bf743069212b2499030b4cd9d9ef8473f6d18dd9e8f2fcdea6cfa7690e4c2",
                 production_lock="fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105",
                 leaf_bytes=536,
                 source={"l2": "5d5d843c02fccaf45b0aed5a6d18d9e1bb629835d203e95de25569f6b8ecf733",
                         "tables": "b9eba3d0d4d7ec0da28a668d559772aa0b14783623e2719ca78e3d0f408ea4dc",
                         "aux": "adb87e4eff76e3c03ff2668fe6deb763101334df4a2cb9abee7deb8f56557fb6"},
                 symbols={"l2": dict(pc=2214942720, bytes=56), "tables": dict(pc=2214942776, bytes=230),
                          "aux": dict(pc=2214943006, bytes=250)},
                 redirected={"w17_first": dict(old=2214646176, new=2214942720, jalr=2214942242),
                             "w17_second": dict(old=2214646228, new=2214942776, jalr=2214942258),
                             "w17_aux_init": dict(old=2214631452, new=2214943006, jalr=2214942378)})
    good = dict(checked_pair=True, published=True, exposed=True, requests=2, copies=2,
                result=0, module_pins=1, random_calls=1, io_reads=19, io_writes=14)
    bad = dict(checked_pair=False, published=False, exposed=False, requests=2, copies=0,
               result=-22, module_pins=0, random_calls=0, io_reads=0, io_writes=0)
    prefix_transport = "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b"
    rows = {k: dict(good, code=L_CODE, copied=L_CODE, data=L_DATA, runtime_data=L_RUNTIME)
            for k in ("candidate", "repeated")}
    rows["parent"] = dict(good, code=prefix_transport, copied=prefix_transport,
                          data="0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf")
    rows.update({n: dict(bad) for n in ("mixed-code", "mixed-data", "corrupt-data-payload")})
    pair = dict(build=build, physical=False, production_selected=False,
                loader=dict(production_selected=False, rows=rows),
                adjacent_negative={n: dict(bad) for n in ("prefix-code-leaf-data", "leaf-code-prefix-data")},
                selected_native={})
    leaves = {
        "l2": dict(original=[2214646176, 2214646228], isolated=dict(pc=2231369728, bytes=56),
                   stock_sha256="89cb3a1b929dd6b369c9fafdb331b435b3b839395dc814f085147b9d9ec0b89b"),
        "tables": dict(original=[2214646228, 2214646484], isolated=dict(pc=2231369784, bytes=234),
                       stock_sha256="2985c1d4b2942d0df642e0ed98d8610ca8129a1c51ee7816e786331a24bc9682"),
        "aux": dict(original=[2214631452, 2214631694], isolated=dict(pc=2231370018, bytes=250),
                    stock_sha256="9d94856f370d548b0bc9f194f914969817c5ab672f6649a3c5d0a41b09dfead7"),
    }
    projections = {
        "l2": (3, dict(call=2, w=1), [[2214611188, [2214709060, 2214707004]], [2214658986, [1049100288, 0, 262144]]],
               ["b2549b60d92be0d5e3e061f9b5f43b006410734cd377480657a23214a275a2dc"] * 3,
               [2035233297, 2035233298, 1049100288]),
        "tables": (174, dict(call=4, w=170), [[2214639912, []], [2214634340, [2]], [2214640302, []], [2214613504, [265]]],
                   ["7c53059893d288c6e04831d3db3babfda4ab8fa75fe080b5730fa8c15f8b823e",
                    "69a11c904126d3abee8c300ee7e926fb8dd57d0a650f39de5f459d2cd3a87ee9",
                    "c7e946bf8bbb7514b973e9ec718109b03831743ce8472ed3bf07b768f9d78d8d"],
                   [1602330916, 1602330920, 1602330940]),
        "aux": (6164, dict(call=2, r=2052, w=4110), [[2214613504, [385]], [2214605396, [95, 2214629230, 1]]],
                ["fb9343d0c9b258a86e30e3a15596c9695c36ce0497f6e13e7d87e458d1575c39",
                 "e38dcf9c56b598de4de34f084b8889de8220a6cd3aabdd6f76f2b0af86a9b161",
                 "a954733d569b157332080cb768a1a7b6a49843a72dd6d6ab1cc0761c3176becf"], [0, 0, 0]),
    }
    for n, (events, counts, calls, digests, returns) in projections.items():
        pair["selected_native"][n] = []
        leaves[n]["cases"] = []
        for seed, digest, returned in zip((1, 2, 7), digests, returns):
            actual = n == "l2" and seed == 7
            summary = dict(seed=seed, events=events, event_digest=digest, clear_words=65536 if actual else 0)
            pair["selected_native"][n].append(summary)
            leaves[n]["cases"].append(dict(summary, abi_preserved=True, counts=counts, calls=calls,
                                            returned=returned, native_clear=actual))
    isolated = dict(leaves=leaves, section_bytes=540, loader_report=P_PAIR, header=HEADER,
                    oracle_checked_both=True, linked_into_firmware=False, hardware=False,
                    interrupt_delivered=False, hosted_tests=3,
                    external_helpers="controlled except actual aligned RV32 clear in L2 seed 7",
                    elf="14930d93eb92effc4e2a56cee2baf37e4f392108a10796d9728935cb9f7b1d00",
                    section="e75e3d654eb984d01a1b3e57c751b7ebc5c7295983eaf7846e22f9eedeea3b58",
                    stock_code="e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643")
    return pair, isolated


def raw_and_cold():
    raw = dict(installed=False, physical=False, pair=P_PAIR, evidence=dict(
        code=P_CODE, data=P_DATA, code_bytes=1099244, data_bytes=25728, ceiling=2214944768,
        elf_pinned=True, detour="6f70a42c", displaced="efe0bfe6", section=".cold_prefix",
        section_sha256=SECTION, section_bytes=194, bridge=[2214942208, 2214942224],
        prefix=[2214942224, 2214942402], code_ranges=[[2214650678, 2214650682], [2214942208, 2214942402]],
        inherited_overlays=[[2214936636, 2214936944], [2214937088, 2214937446], [2214937600, 2214939254],
                            [2214939392, 2214940288], [2214941184, 2214941644]],
        preserved=dict(prologue=[2214650672, 2214650678], selected_gate_jal=2214650746,
                       selected_gate_target=2214883328, post_gate_branch=2214650750, start_write_pc=2214650762,
                       start_word=1049642760, stock_target_not_allowlisted=2214656050),
        absolute_symbols=dict(w17_first=2214646176, w17_second=2214646228, w17_aux_init=2214631452,
                              w17_diag=2214611188, w17_lookup=2214656690, w17_primary_init=2214634428,
                              w17_rx_init=2214633416, w17_rejoin=2214650746),
        text=dict(setup_call_sites=[2214942208], terminal_jal=2214942220, helper_call_sites=dict(
            w17_first=[2214942242], w17_second=[2214942258], w17_aux_init=[2214942378],
            w17_diag=[2214942310, 2214942362], w17_lookup=[2214942274, 2214942326],
            w17_primary_init=[2214942370], w17_rx_init=[2214942386]))))
    checks = [
        (2214650672, 196, "721d3d77c372ef025145191e1c8119604ebe1dfe5e5e9da0a08446712123bbcc"),
        (2214883328, 12, "5ef228f1a34971ef48ee6f3d166cdc7da0925cf38d9625b9a8daf72a822f40d6"),
        (2214942208, 194, SECTION),
    ]
    jals = {
        "0x8400e336": (0, 2214942208, "6f70a42c"), "0x8400e37a": (1, 2214883328, "ef807348"),
        "0x8400e3b6": (1, 2214611188, "ef60efd3"), "0x8400e3c0": (1, 2214656690, "ef10206f"),
        "0x8400e3e0": (1, 2214611188, "ef604fd1"), "0x8400e3ee": (1, 2214611188, "ef606fd0"),
    }
    # Only the named s7 C-call witness fields are projected; observer_window is a fixture container.
    c_call = dict(edge=dict(expected_ra=2214942212, source=2214942208, target=2214942224,
                            rd=1, instruction="ef000001"), link_matches_ra=True, resume_pc=2214942212,
                  entry=dict(pc=2214942224, ra=2214942212), **{"return": {"bytes": 4}})
    cand = dict(initial_raw_copy=pre(P_CODE, P_RUNTIME),
                checked_code_spans=[dict(pc=p, bytes=b, sha256=h) for p, b, h in checks],
                bound_jals={p: dict(rd=r, target=t, instruction=i) for p, (r, t, i) in jals.items()},
                first_reset_proof_boundary=dict(status="proved", expected_return_pc=2214609418,
                                                returned_pc=2214609418, call=dict(method="reset", phase_ordinal=1, returned=True)),
                native_reset_proof=dict(observer_window=dict(c_call=c_call), pc_hits_all_contexts=dict(helper_lookup=2)))
    cold = dict(schema="w17-cold-wrapper-observer/v1", candidate_availability="bound",
                scope="checked-loader-publications/reader-stage-native-reset/passive-offline",
                physical=False, post_load_elf=False, pre_load_symbol_observers_only=True,
                references=dict(ingress=INGRESS, native_events=EVENTS), cases=dict(candidate=cand))
    return raw, cold


def fixture():
    pair, isolated = pair_and_isolated()
    raw, cold = raw_and_cold()
    sequence = [
        ("public", 2214650672, 2214592884, [0, 1049649152, 0]),
        ("bridge", 2214942208, 2214592884, [0, 1049649152, 0]),
        ("l2.entry", 2214942720, 2214942246, [0, 1049649152, 0]),
        ("clear", 2214658986, 2214942246, [1049100288, 0, 262144]),
        ("l2.return", 2214942246, 2214942246, [1049100288, 0, 0]),
        ("tables.entry", 2214942776, 2214942262, [1049100288, 0, 0]),
        ("tables.return", 2214942262, 2214942262, [1049347184, 1049649152, 2214711224]),
        ("aux.entry", 2214943006, 2214942382, [1049287792, 1049640960, 2214711200]),
        ("registration", 2214605396, 2214943196, [95, 2214629230, 1]),
        ("aux.return", 2214942382, 2214942382, [0, 1638656, 96]),
        ("gate_call", 2214650746, 2214942212, [0, 1048612894, 1049641152]),
        ("gate", 2214883328, 2214650750, [0, 1048612894, 1049641152]),
    ]
    boot = dict(schema="cold-init-leaf-reset/v1", scope="checked-loader-published/raw-reset/observed-no-release",
                pair="e2f3f9a36d2329b7d907d366920a648b57908ee8e7b4dfe66fda4f2106298d9c",
                physical=False, hardware_release=False, physical_data_irq_proven=False, after_gate_hits=0,
                earlier_ingress=INGRESS, native_event_digest=EVENTS, pre=pre(L_CODE, L_RUNTIME), clear_words=65536,
                closed_samples=[dict(admission=0, parked=[1] * 8) for _ in range(5)],
                coordinator=dict(discovered=True, queried=True, hart=0, reset_pc="0x8400420a"),
                post_clear_observer_boundary=dict(stopped=2214942776, resumed=2214942776),
                bus=[["aux", "r", "0x1fb50a04", 4, 3], ["aux", "r", "0x1fb50fe8", 4, 1],
                     ["aux", "w", "0x1fb50a04", 4, 3], ["aux", "w", "0x1fb50fe8", 4, 1],
                     ["l2", "w", "0x1ec0f200", 4, 1], ["tables", "w", "0x3e9021f0", 2, 1]],
                sequence=[dict(label=n, pc=p, ra=r, a=a) for n, p, r, a in sequence])
    return {"s3": pair, "s4": boot, "s5": isolated, "s6": raw, "s7": cold, "s8": cov.PREFIX_LISTING + "\n"}


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.receipts = fixture()

    def test_exclusive_owned_union_and_entire_public_envelope(self):
        report = cov.audit(self.receipts)
        self.assertEqual(report["exclusive_bytes"], dict(
            linked_wrapper_overlay_including_patch=198, linked_leaves=536, linked_owned_union=734,
            public_checked_envelope=196, public_retained_native=128, public_bypassed_native=64,
            original_leaf_windows_not_added=550, isolated_leaf_text_not_added=540))
        regions = report["regions"]
        public = ["prologue", "detour", "bypassed", "gate_call", "continuation"]
        expected = ["0x8400e330", "0x8400e336", "0x8400e33a", "0x8400e37a", "0x8400e37e", "0x8400e3f4"]
        for i, part in enumerate(public):
            self.assertEqual(regions["public." + part]["interval"], expected[i:i+2])
        self.assertEqual(regions["island.bridge"]["owned_bytes"], 16)
        self.assertEqual(regions["island.c_prefix"]["owned_bytes"], 178)
        self.assertEqual(regions["leaf.tables"]["interval"], ["0x84055838", "0x8405591e"])
        self.assertEqual(regions["leaf.tables"]["isolated_equivalence"]["interval"], ["0x85000038", "0x85000122"])
        self.assertEqual(sum(r["owned_bytes"] for r in regions.values()), 734)

    def test_native_delegation_does_not_credit_a_body(self):
        report = cov.audit(self.receipts)
        deps = {d["name"]: d for d in report["unresolved_native_selected"]}
        self.assertEqual(len(deps), 11)
        self.assertTrue(all(d["owned_bytes"] == 0 for d in deps.values()))
        self.assertEqual({e["caller"] for e in deps["leaf lookup"]["edges"]}, {"leaf.aux", "leaf.tables"})
        self.assertEqual({e["caller"] for e in deps["w17_diag"]["edges"]},
                         {"island.c_prefix", "public.continuation", "leaf.l2"})
        for n in ("aligned native clear", "native registration", "selected gate"):
            self.assertTrue(any("s4 combined reset" in v for edge in deps[n]["edges"] for v in edge["evidence"]))
        self.assertEqual(report["regions"]["public.continuation"]["reset"], "not observed after gate")
        self.assertFalse(report["fully_reconstructed"])

    def test_swapped_symbol_names_and_consistently_shifted_addresses_fail(self):
        redirected = self.receipts["s3"]["build"]["redirected"]
        redirected["w17_first"], redirected["w17_second"] = redirected["w17_second"], redirected["w17_first"]
        with self.assertRaisesRegex(cov.InvalidEvidence, r"s3.build.redirected"):
            cov.audit(self.receipts)
        moved = fixture()
        # All three child symbols still touch, with the same aggregate size and room below the ceiling.
        for symbol in moved["s3"]["build"]["symbols"].values():
            symbol["pc"] += 2
        for redirect in moved["s3"]["build"]["redirected"].values():
            redirect["new"] += 2
        for step in moved["s4"]["sequence"]:
            if step["label"].endswith(".entry"):
                step["pc"] += 2
        with self.assertRaisesRegex(cov.InvalidEvidence, r"s3.build.redirected"):
            cov.audit(moved)

    def test_overlap_including_overlay_parent_counted_again(self):
        self.receipts["s3"]["build"]["symbols"]["tables"]["bytes"] = 234
        self.receipts["s3"]["build"]["leaf_bytes"] = 540
        with self.assertRaisesRegex(cov.InvalidEvidence, "overlap/double count.*tables.*aux"):
            cov.audit(self.receipts)
        doubled = fixture()
        doubled["s6"]["evidence"]["code_ranges"].append([2214942208, 2214942224])
        with self.assertRaisesRegex(cov.InvalidEvidence, "overlap/double count"):
            cov.audit(doubled)

    def test_original_and_isolated_lineage_are_not_candidate_addresses(self):
        self.receipts["s5"]["leaves"]["aux"]["original"] = [2214631454, 2214631696]
        with self.assertRaisesRegex(cov.InvalidEvidence, r"s5.aux.original lineage"):
            cov.audit(self.receipts)
        substituted = fixture()
        substituted["s5"]["leaves"]["tables"]["isolated"]["bytes"] = 230
        with self.assertRaisesRegex(cov.InvalidEvidence, r"s5.tables.isolated lineage"):
            cov.audit(substituted)

    def test_boundaries(self):
        self.assertEqual(cov.exclusive({"x": (0x84055800, 0x84055838), "y": (0x84055838, 0x8405591e)}, "adjacent"), 286)
        with self.assertRaisesRegex(cov.InvalidEvidence, "invalid half-open"):
            cov.exclusive({"odd": (0x84055801, 0x84055838)}, "odd")
        self.receipts["s3"]["build"]["symbols"]["aux"]["pc"] = 0x84056000
        with self.assertRaisesRegex(cov.InvalidEvidence, "aux outside"):
            cov.audit(self.receipts)

    def test_loader_is_not_reset_and_runtime_is_not_raw_data(self):
        self.receipts["s3"]["loader"]["rows"]["repeated"]["published"] = False
        with self.assertRaisesRegex(cov.InvalidEvidence, r"s3.loader.repeated.published"):
            cov.audit(self.receipts)
        wrong = fixture()
        wrong["s4"]["pre"]["runtime_data"]["sha256"] = L_DATA
        with self.assertRaisesRegex(cov.InvalidEvidence, r"s4.pre"):
            cov.audit(wrong)
        absent = fixture()
        absent["s4"]["sequence"].pop(6)  # tables entry is not alone sufficient
        with self.assertRaisesRegex(cov.InvalidEvidence, r"s4.reset label/pc/ra"):
            cov.audit(absent)

    def test_gate_and_return_lineage(self):
        self.receipts["s4"]["sequence"][-1]["pc"] = 2214656050  # retail target, not selected
        with self.assertRaisesRegex(cov.InvalidEvidence, r"s4.reset label/pc/ra"):
            cov.audit(self.receipts)
        off_by_two = fixture()
        off_by_two["s4"]["sequence"][2]["ra"] -= 2
        with self.assertRaisesRegex(cov.InvalidEvidence, r"s4.reset label/pc/ra"):
            cov.audit(off_by_two)
        after = fixture()
        after["s4"]["after_gate_hits"] = 1
        with self.assertRaisesRegex(cov.InvalidEvidence, r"s4.after_gate_hits"):
            cov.audit(after)

    def test_mutually_consistent_fake_oracle_digest_still_fails_pin(self):
        self.receipts["s3"]["selected_native"]["l2"][0]["event_digest"] = "e" * 64
        self.receipts["s5"]["leaves"]["l2"]["cases"][0]["event_digest"] = "e" * 64
        with self.assertRaisesRegex(cov.InvalidEvidence, r"s3.selected_native.l2"):
            cov.audit(self.receipts)

    def test_missing_prefix_witness_or_modified_listing(self):
        del self.receipts["s7"]["cases"]["candidate"]["native_reset_proof"]["observer_window"]["c_call"]
        with self.assertRaisesRegex(cov.InvalidEvidence, "missing C prefix reset witness"):
            cov.audit(self.receipts)
        changed = fixture()
        changed["s8"] = changed["s8"].replace("last = w17_rx_init()", "last = w17_primary_init()")
        with self.assertRaisesRegex(cov.InvalidEvidence, "s8 prefix.c listing mismatch"):
            cov.audit(changed)

    def test_unsupported_claim_and_read_only_cli(self):
        self.receipts["s3"]["fully_reconstructed"] = True  # external assertion grants no credit
        with self.assertRaisesRegex(cov.IncompleteClaim, r"public.continuation.*selected gate"):
            cov.audit(self.receipts, require_full=True)
        with TemporaryDirectory() as tmp:
            for n, rel in cov.PATHS.items():
                p = Path(tmp) / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(self.receipts[n] if n == "s8" else json.dumps(self.receipts[n]), encoding="utf-8")
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cov.main(["--root", tmp]), 0)
            self.assertEqual(err.getvalue(), "")
            self.assertEqual(json.loads(out.getvalue())["exclusive_bytes"]["linked_owned_union"], 734)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cov.main(["--root", tmp, "--require-full"]), 1)
            self.assertIn("fully reconstructed claim rejected", err.getvalue())
            (Path(tmp) / cov.PATHS["s3"]).write_text('{"build": {}, "build": {}}', encoding="utf-8")
            with self.assertRaisesRegex(cov.InvalidEvidence, "duplicate JSON member"):
                cov.load(tmp)


class CatalogueTest(unittest.TestCase):
    def test_repository_receipts_when_available(self):
        root = Path(os.environ.get("W19_REPO_ROOT", "."))
        if "W19_REPO_ROOT" not in os.environ and not (root / cov.PATHS["s3"]).is_file():
            self.skipTest("set W19_REPO_ROOT to the read-only checkout with s3--s8")
        result = cov.audit(cov.load(root))
        self.assertEqual(result["exclusive_bytes"]["linked_owned_union"], 734)
        self.assertFalse(result["fully_reconstructed"])


if __name__ == "__main__":
    unittest.main()
