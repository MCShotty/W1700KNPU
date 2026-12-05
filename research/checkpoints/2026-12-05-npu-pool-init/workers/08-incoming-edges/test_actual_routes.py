"""Inline join controls; W26_ACTUAL=1 also checks already-exported local artifacts."""
from hashlib import sha256
import json
import os
import struct
import unittest

from actual_routes import actual_inputs, join_actual
from test_w26_routes import BASE, fixture
from w26_routes import EvidenceError


# This is a miniature file format fixture, not an executable pool implementation.
_LOOPS = (
    ("small", 0x84004ed2, 0x84004ede, "2310f500", 16384),
    ("regular", 0x84004ef6, 0x84004f02, "2310f500", 28672),
    ("zero", 0x84004f1e, 0x84004f28, "23900700", 28672),
    ("reset", 0x84004e42, 0x84004e4e, "2310f700", 16384),
)
_START = 0x84059000
_PUBLIC = [["entry", 0, 0x84004e76, 0x84000170], ["returned", 0, 0x84000170, 0]]
_GETTERS = [[0x8a, 0x84004eca], [0x12, 0x84004eee], [0x1d, 0x84004f2c]]
_READS = [[0x84004f0a, False], [0x84004f16, True]]
_MARKS = [["reset", 0x84004e1c, 0x46510008], ["acquire-A", 0x840064b4, 0x84004e2c],
          ["acquired-A", 0x84004e2c, 0x84004e2c], ["acquire-B", 0x840064b4, 0x84004e38],
          ["acquired-B", 0x84004e38, 0x84004e38], ["release-A", 0x8400651c, 0x84004e66],
          ["release-B", 0x8400651c, 0x46510008], ["reset-return", 0x46510008, 0]]


def _digest(raw):
    return sha256(raw).hexdigest()


def _json(doc):
    return json.dumps(doc, sort_keys=True).encode()


def _jal(pc, dest, rd):
    delta = dest - pc
    assert delta % 2 == 0 and -(1 << 20) <= delta < 1 << 20
    imm = delta & 0x1fffff
    return struct.pack("<I", ((imm & 0x100000) << 11) | ((imm & 0x7fe) << 20)
                       | ((imm & 0x800) << 9) | (imm & 0xff000) | (rd << 7) | 0x6f)


def _elf(sections, symbols):
    image, names, strings = bytearray(52), bytearray(b"\0"), bytearray(b"\0")
    records = [bytes(40)]

    def append_name(table, name):
        off = len(table)
        table.extend(name.encode("ascii") + b"\0")
        return off

    def section(name, typ, flags, addr, body, link=0, ent=0):
        label = append_name(names, name)
        records.append(struct.pack("<10I", label, typ, flags, addr, len(image), len(body), link,
                                   int(typ == 2), 1, ent))
        image.extend(body)
        return len(records) - 1

    indices = {name: section(name, 1, 6, at, blob) for name, (at, blob) in sections.items()}
    table = bytearray(16)
    for name, (pc, size, owner) in symbols.items():
        table.extend(struct.pack("<IIIBBH", append_name(strings, name), pc, size, 0x12, 0, indices[owner]))
    strtab = section(".strtab", 3, 0, 0, strings)
    section(".symtab", 2, 0, 0, table, link=strtab, ent=16)
    shstr = section(".shstrtab", 3, 0, 0, names)
    image[:52] = struct.pack("<16sHHIIIIIHHHHHH", b"\x7fELF\x01\x01\x01", 2, 243, 1,
                             0x84004ed2, 0, len(image), 0, 52, 0, 0, 40, len(records), shstr)
    return bytes(image) + b"".join(records)


def _loop_record(label, count, resume, pc):
    # Independent serialization of the deterministic receipt hash inputs.
    words = [(0 if label == "zero" else i).to_bytes(2, "little") for i in range(count)]
    ordered = b"".join((2*i).to_bytes(4, "little") + word for i, word in enumerate(words))
    return dict(halfwords=count, rejoin=resume, all_registers_matched=True, store_pcs=[pc],
                ordered=_digest(ordered), contents=_digest(b"".join(words)))


def _synthetic(*, hook_links=False, extra_edit=False):
    parent = fixture(*((pc, old) for _, pc, _, old, _ in _LOOPS)).ljust(0x59800, b"\0")
    index, zero = _START + 32, _START + 38
    sh_ret = bytes.fromhex("23900700 8280")
    sections = {".pool_text": (index, sh_ret * 2)}
    symbols = {"w26_index_fill": (index, 6, ".pool_text"), "w26_zero_fill": (zero, 6, ".pool_text")}
    code, rbuf, c_sources, expected_loops = bytearray(parent), bytearray(), {}, {}
    fills = {"parent": {}, "child": {}}
    for i, (label, site, resume, old, n) in enumerate(_LOOPS):
        at, callee = _START + i*8, zero if label == "zero" else index
        sec = f".hook_{label}"
        sections[sec] = site, _jal(site, at, int(hook_links and label == "reset"))
        symbols[f"w26_{label}_hook"] = (site, 4, sec)
        symbols[f"w26_{label}_route"] = (at, 8, ".pool_routes")
        rbuf.extend(_jal(at, callee, 1) + _jal(at + 4, resume, 0))
        c_sources[label] = dict(loop=label, count=n, entry=callee, link=at + 4)
        expected_loops[label] = dict(site=site, join=resume, old_word=old, halfwords=n)
        if label != "reset":
            fills["parent"][label] = _loop_record(label, n, resume, site)
            fills["child"][label] = dict(fills["parent"][label], store_pcs=[callee])
    sections[".pool_routes"] = _START, bytes(rbuf)
    elf = _elf(sections, symbols)
    for addr, raw in sections.values():
        code[addr - BASE:addr - BASE + len(raw)] = raw
    if extra_edit:
        code[0] ^= 4
    child = bytes(code)

    def publication(raw, label):
        sig, dat, live = _digest(raw), _digest(label.encode()), _digest((label + " live").encode())
        return (dict(code=sig, data=dat),
                dict(code=sig, copied=sig, data=dat, runtime_data=live, checked_pair=True, published=True, result=0))

    prev, p_row = publication(parent, "parent")
    build, c_row = publication(child, "child")
    previous = _json(dict(build=prev, loader=dict(rows=dict(candidate=p_row))))
    build.update(parent=_digest(previous), parent_code=prev["code"], parent_data=prev["data"], elf=_digest(elf),
                 different_code_bytes=sum(a != b for a, b in zip(parent, child)), loops=expected_loops,
                 sections={k: dict(pc=pc, bytes=len(raw), sha256=_digest(raw)) for k, (pc, raw) in sections.items()},
                 symbols={k: dict(pc=at, bytes=n) for k, (at, n, _) in symbols.items() if not k.endswith("_hook")})
    pair = _json(dict(build=build, loader=dict(rows=dict(candidate=c_row)), physical=False, production_selected=False))
    old_boot = b"{}\n"
    labels = ["small", "regular", "zero"]
    chron = [["store", f"{pool}-{op}-{field}", 4, value if field == "selector" else 0]
             for pool, op, value in (("secondary", "pop", 28), ("secondary", "put", 29),
                                     ("regular", "pop", 19), ("regular", "put", 20))
             for field in ("selector", "companion")]
    finish = {k: ["fill", k, row["halfwords"], row["ordered"]] for k, row in fills["parent"].items()}
    chron += [["getter", *_GETTERS[0]], ["store", "secondary-pointer", 4, "8a"], finish["small"],
              ["store", "secondary-consumer", 2, 0], ["store", "secondary-producer", 2, 0],
              ["getter", *_GETTERS[1]], ["store", "regular-pointer", 4, "12"], finish["regular"],
              ["resident", *_READS[0]], ["wait", 100, 0x84004f16], ["resident", *_READS[1]], finish["zero"],
              ["getter", *_GETTERS[2]], ["store", "last-pointer", 4, "1d"],
              ["store", "regular-consumer", 2, 0], ["store", "regular-producer", 2, 0]]
    cold, cohorts = {}, {}
    for side, row in (("parent", p_row), ("child", c_row)):
        cold[side] = dict(public=_PUBLIC, getters=[[*item, 0x10000] for item in _GETTERS], loops=fills[side],
                          reinit_public_entries=0, sources=[c_sources[k] for k in labels] if side == "child" else [],
                          rejoin_order=labels, resident_reads=_READS, wait_entries=1, pointer_publications_match=True,
                          sequence=chron)
        cohorts[side] = dict(pre=dict(code=dict(sha256=row["copied"]), runtime_data=dict(sha256=row["runtime_data"])))
    boot = _json(dict(schema="w26-pool-cold/v1", scope="two-loader-resets/normal-cold/pre-use-pool-initialization",
                      pair=_digest(pair), previous=_digest(old_boot), physical=False, forced_ready=False,
                      observer_writes=False, cohorts=cohorts, initializer=cold))
    case = dict(marks=_MARKS, sources=[c_sources["reset"]], parent_pc=None, child_pc=None, returned=0,
                events=16397, index_stores=16384, status_reads=[1, 1], secondary_cursor=[0, 0], regular_table_unchanged=True)
    reset = _json(dict(pair=_digest(pair), kind="reset", physical=False, device_owned_ids=0, modeled_callees=[],
                       secondary_entries=16384, regular_fixture_limit=28672,
                       cases={f"h{h}:{s}": case for h in (0, 2, 7) for s in (0, 1)}))
    return dict(parent_code=parent, child_code=child, elf=elf, pair=pair, parent_pair=previous,
                boot=boot, parent_boot=old_boot, reset=reset)


class SyntheticArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = _synthetic()

    def test_join_and_legacy_boot_without_digest_pin(self):
        result = join_actual(**self.inputs)
        hook = result["hooks"]["reset"]
        self.assertEqual(hook["dispatch"]["target"], _START + 24)
        self.assertIsNone(hook["dispatch"]["link_value"])
        self.assertEqual(hook["c_call"]["link_value"], _START + 28)
        self.assertEqual(hook["rejoin"]["target"], 0x84004e4e)
        self.assertEqual(result["cold"]["child"]["sequence_counts"],
                         dict(getter=3, fill=3, store=15, resident=2, wait=1))
        self.assertEqual(result["cold"]["parent"]["sources"], [])
        self.assertEqual(result["standalone_reset"]["marks"], _MARKS)
        prior = json.loads(self.inputs["boot"])
        for row in prior["initializer"].values():
            del row["sequence"]
        legacy = join_actual(**dict(self.inputs, boot=_json(prior)))
        self.assertIsNone(legacy["cold"]["child"]["sequence_counts"])
        self.assertNotEqual(result["artifact_sha256"]["boot"], legacy["artifact_sha256"]["boot"])

    def test_rehashed_invalid_code_edits(self):
        with self.assertRaisesRegex(EvidenceError, "wrong dispatch"):
            join_actual(**_synthetic(hook_links=True))
        with self.assertRaisesRegex(EvidenceError, "CODE differs outside"):
            join_actual(**_synthetic(extra_edit=True))

    def test_elf_binding(self):
        with self.assertRaisesRegex(EvidenceError, "ELF digest"):
            join_actual(**dict(self.inputs, elf=self.inputs["elf"][:-1]))

    def test_bad_receipt_pairing_and_observations(self):
        for err, mutate in (
            ("receipt pairing", lambda d: d.update(pair="0" * 64)),
            ("real caller link", lambda d: d["initializer"]["child"]["public"][1].__setitem__(2, 0x84000174)),
            ("wrong getter args", lambda d: d["initializer"]["child"]["getters"][1].__setitem__(1, 0x84004ef0)),
            ("unexpected reinitializer entry", lambda d: d["initializer"]["child"].update(reinit_public_entries=1)),
            ("source entry/link/count", lambda d: d["initializer"]["child"]["sources"][0].update(count=1)),
            ("expanded cold sequence", lambda d: [r["sequence"].pop(0) for r in d["initializer"].values()]),
        ):
            bad = json.loads(self.inputs["boot"])
            mutate(bad)
            with self.subTest(err=err), self.assertRaisesRegex(EvidenceError, err):
                join_actual(**dict(self.inputs, boot=_json(bad)))
        bad = json.loads(self.inputs["reset"])
        bad["cases"]["h0:0"]["marks"][0][-1] = 0x84009996  # not a link from the native tail
        with self.assertRaisesRegex(EvidenceError, "paired public reset evidence"):
            join_actual(**dict(self.inputs, reset=_json(bad)))


@unittest.skipUnless(os.environ.get("W26_ACTUAL") == "1", "requires W26_ACTUAL=1 and local W25/W26 exports")
class ActualArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = join_actual(**actual_inputs())

    def test_actual_named_edges_and_raw_elf_hooks(self):
        for side in ("parent", "child"):
            rows = self.report["images"][side]["routes"]
            self.assertEqual((rows[0]["pc"], rows[0]["target"], rows[0]["return_address"]),
                             (0x8400016c, 0x84004e76, 0x84000170))
            self.assertEqual([(r["pc"], r["target"], r["return_address"]) for r in rows[1:4]],
                             [(0x84004ec8, 0x84005200, 0x84004eca), (0x84004eec, 0x84005200, 0x84004eee),
                              (0x84004f2a, 0x84005200, 0x84004f2c)])
            self.assertEqual((rows[-1]["pc"], rows[-1]["target"], rows[-1]["return_address"]),
                             (0x84009992, 0x84004e1c, None))
        hooks = self.report["hooks"]
        self.assertEqual(set(hooks), {r[0] for r in _LOOPS})
        for (key, site, resume, old, n), start, link in zip(
                _LOOPS, (0x84059000, 0x840590a0, 0x84059140, 0x840591e0),
                (0x8405904c, 0x840590ec, 0x84059194, 0x84059230), strict=True):
            h = hooks[key]
            self.assertEqual((h["dispatch"]["pc"], h["dispatch"]["target"], h["dispatch"]["link_value"],
                              h["parent_sh_bytes_le"], h["halfwords"]), (site, start, None, old, n))
            self.assertEqual((h["c_call"]["target"], h["c_call"]["link_value"]),
                             (0x840592a0 if key == "zero" else 0x84059284, link))
            self.assertEqual((h["rejoin"]["target"], h["rejoin"]["link_value"]), (resume, None))

    def test_actual_cold_and_standalone_are_distinct(self):
        for side, c_entries in (("parent", 0), ("child", 3)):
            row = self.report["cold"][side]
            self.assertEqual((row["public"], row["getters"], row["reinit_public_entries"], len(row["sources"])),
                             (_PUBLIC, _GETTERS, 0, c_entries))
            self.assertEqual(row["halfwords"], dict(small=16384, regular=28672, zero=28672))
            if row["sequence_counts"] is not None:
                self.assertEqual(row["sequence_counts"], dict(getter=3, fill=3, store=15,
                                                               resident=row["wait_entries"] + 1, wait=row["wait_entries"]))
        reset = self.report["standalone_reset"]
        self.assertEqual((reset["caller_link"], len(reset["cases"]), reset["marks"]), (0x46510008, 6, _MARKS))
        self.assertEqual(reset["child_sources_per_case"],
                         [dict(loop="reset", entry=0x84059284, link=0x84059230, count=16384)])
        self.assertIsNone(self.report["scope"]["outer_caller"])
        self.assertFalse(self.report["scope"]["execution_performed"])


if __name__ == "__main__":
    unittest.main()
