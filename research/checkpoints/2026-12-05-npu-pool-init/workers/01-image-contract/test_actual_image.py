"""Actual-layout controls: synthetic by default, optional pinned local artifacts."""
from copy import deepcopy
from dataclasses import replace
import os
import struct
import unittest

import actual_image
from test_w26_contract import BASE, Section, at, digest, edit, elf_fixture, flip, jal, raw_fixture
import w26_contract as w26


# Independent s18 instruction vectors; the .pool_text stand-ins are not C code.
def words(*values):
    return struct.pack(f"<{len(values)}I", *values)


_SAVE = words(0xFC010113, 0x00112023, 0x00512223, 0x00612423, 0x00712623, 0x01C12823,
              0x01D12A23, 0x01E12C23, 0x01F12E23, 0x02A12023, 0x02B12223, 0x02C12423,
              0x02D12623, 0x02E12823, 0x02F12A23, 0x03012C23, 0x03112E23)
_RESTORE = words(0x00012083, 0x00412283, 0x00812303, 0x00C12383, 0x01012E03, 0x01412E83,
                 0x01812F03, 0x01C12F83, 0x02012503, 0x02412583, 0x02812603, 0x02C12683,
                 0x03012703, 0x03412783, 0x03812803, 0x03C12883, 0x04010113)
_LAYOUT = (
    # tag, old SH VMA, route VMA, C call PC, callee, tail-jump PC, native join
    ("small", 0x84004ED2, 0x84059000, 0x84059048, 0x84059284, 0x8405909C, 0x84004EDE),
    ("regular", 0x84004EF6, 0x840590A0, 0x840590E8, 0x84059284, 0x8405913C, 0x84004F02),
    ("zero", 0x84004F1E, 0x84059140, 0x84059190, 0x840592A0, 0x840591DC, 0x84004F28),
    ("reset", 0x84004E42, 0x840591E0, 0x8405922C, 0x84059284, 0x84059280, 0x84004E4E),
)
_INDEX = (at(0x00070593), words(0x02A12023, 0x03012283, 0x02512A23))
_ARGS = dict(small=_INDEX, regular=_INDEX,
             zero=(words(0x00078513, 0x40F705B3, 0x0015D593), at(0x02A12A23)),
             reset=(words(0x00070513, 0x00068593), words(0x02A12823, 0x02C12283, 0x02512A23)))


def actual_fixture():
    hooks, routes, functions = [], bytearray(), []
    for key, site, pc, call, callee, tail, join in _LAYOUT:
        args, post = _ARGS[key]
        blob = _SAVE + args + jal(call, callee, 1) + post + _RESTORE + jal(tail, join, 0)
        hooks.append(Section(f".hook_{key}", f"w26_{key}_hook", site, jal(site, pc, 0)))
        functions.append((f"w26_{key}_route", ".pool_routes", pc, len(blob)))
        routes.extend(blob)
    functions += [("w26_index_fill", ".pool_text", 0x84059284, 28), ("w26_zero_fill", ".pool_text", 0x840592A0, 30)]
    sections = (*sorted(hooks, key=lambda s: s.pc), Section(".pool_routes", "", 0x84059000, bytes(routes)),
                Section(".pool_text", "", 0x84059284, b"\x01\x00" * 29))
    elf = elf_fixture(sections, segments=True, functions=functions)
    parent, child = raw_fixture(sections)
    pins = w26.ActualPins(digest(elf), digest(parent), digest(child), {s.name: digest(s.data) for s in sections})
    return elf, parent, child, pins


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def section_table(elf):
    width, count, names_index = struct.unpack_from("<3H", elf, 46)
    shoff = u32(elf, 32)
    offset, size = struct.unpack_from("<2I", elf, shoff + names_index * width + 16)
    return shoff, width, count, names_index, elf[offset:offset + size]


def header_at(elf, name):
    shoff, width, count, _, strings = section_table(elf)
    for off in range(shoff + width, shoff + width * count, width):
        start = u32(elf, off)
        if strings[start:strings.index(b"\0", start)].decode("ascii") == name:
            return off
    raise AssertionError(f"no section {name}")


def hidden_section(elf, kind, flags, size):
    shoff, width, count, names_index, strings = section_table(elf)
    data = bytearray(elf)
    data.extend(bytes(-len(data) % 2))
    payload_at = len(data)
    if kind != 8:
        data.extend(bytes(size))
    names_at = len(data)
    new_strings = strings + b".hidden\0"
    data.extend(new_strings)
    data.extend(bytes(-len(data) % 4))
    new_shoff = len(data)
    data.extend(elf[shoff:shoff + width * count])
    struct.pack_into("<2I", data, new_shoff + names_index * width + 16, names_at, len(new_strings))
    data.extend(words(len(strings), kind, flags, 0x840597F0, payload_at, size, 0, 0, 2, 0))
    struct.pack_into("<I", data, 32, new_shoff)
    struct.pack_into("<H", data, 48, count + 1)
    return bytes(data)


class _Controls:
    @classmethod
    def prepare(cls):
        cls.sections = {s.name: s for s in w26.inspect_actual_elf(cls.elf).sections}
        cls.report = w26.validate_actual(cls.elf, cls.parent, cls.child, code_base=cls.base, pins=cls.pins)

    def refused(self, why, *, elf=None, parent=None, child=None, section_pin=None):
        elf = self.elf if elf is None else elf
        parent = self.parent if parent is None else parent
        child = self.child if child is None else child
        pins = w26.ActualPins(digest(elf), digest(parent), digest(child),
                              dict(self.pins.section_sha256) | (section_pin or {}))
        with self.assertRaisesRegex(w26.ContractError, why):
            w26.validate_actual(elf, parent, child, code_base=self.base, pins=pins)

    def edge_control(self, name, pc, target, rd, why):
        sec = self.sections[name]
        word, rel = jal(pc, target, rd), pc - sec.vma
        self.refused(why, elf=edit(self.elf, sec.file_offset + rel, word), child=edit(self.child, pc - self.base, word),
                     section_pin={name: digest(edit(sec.payload, rel, word))})

    def test_exact_layout_and_changed_byte_accounting(self):
        r, d = self.report, self.report.delta
        self.assertEqual((r.hook_bytes, r.route_bytes, r.c_body_bytes, d.linked_section_bytes), (16, 644, 58, 718))
        self.assertEqual((d.elf_file_bytes, d.code_file_bytes), (len(self.elf), len(self.child)))
        self.assertTrue(d.loop_bodies_pinned)
        self.assertEqual(tuple((q.key, q.site, q.route_vma, q.call_pc, q.callee_vma, q.join_pc, q.join)
                               for q in r.routes), _LAYOUT)
        self.assertEqual({f.name: f.size for f in r.functions if f.section == ".pool_text"},
                         {"w26_index_fill": 28, "w26_zero_fill": 30})
        last, total = 0, 0
        for s in d.sections:
            self.assertEqual(s.vma - self.base, s.code_offset)
            start, end = s.code_offset, s.code_offset + s.section_bytes
            self.assertTrue(self.parent[last:start] == self.child[last:start])
            self.assertTrue(self.elf[s.file_offset:s.file_offset + s.section_bytes] == self.child[start:end])
            count = sum(a != b for a, b in zip(self.parent[start:end], self.child[start:end], strict=True))
            self.assertEqual(s.changed_bytes, count)
            self.assertEqual(sum(run.size for run in s.changed_runs), count)
            total += count
            last = end
        self.assertTrue(self.parent[last:] == self.child[last:])
        self.assertEqual(d.changed_bytes, total)
        self.assertEqual(d.changed_bytes, sum(a != b for a, b in zip(self.parent, self.child, strict=True)))
        self.assertLess(d.changed_bytes, d.linked_section_bytes)

    def test_redigested_hook_rd_and_wrong_path(self):
        for key, site, route, *_ in _LAYOUT:
            with self.subTest(hook=key):
                self.edge_control(f".hook_{key}", site, route, 1, "expected rd=x0.*got rd=x1")
        self.edge_control(".hook_small", 0x84004ED2, 0x84059000, 5, "got rd=x5")
        self.edge_control(".hook_reset", 0x84004E42, 0x84059000, 0, "target=")

    def test_redigested_call_and_join_edges(self):
        for key, _, _, call, callee, tail, join in _LAYOUT:
            with self.subTest(route=key):
                self.edge_control(".pool_routes", call, callee, 0, "C call.*got rd=x0")
                self.edge_control(".pool_routes", tail, join, 1, "native join.*got rd=x1")
                self.edge_control(".pool_routes", tail, join + 2, 0, "native join.*target=")
        self.edge_control(".pool_routes", 0x84059190, 0x84059284, 1, "C call.*target=")

    def test_redigested_address_width_and_hidden_allocations(self):
        s = self.sections[".hook_reset"]
        h, off = header_at(self.elf, s.name), s.vma - self.base
        restored = edit(self.child, off, self.parent[off:off + s.size])
        self.refused("wrong linked VMA", elf=edit(self.elf, h + 12, at(s.vma + 2)),
                     child=edit(restored, off + 2, s.payload))
        for width in (2, 6):
            with self.subTest(width=width):
                new = self.elf[s.file_offset:s.file_offset + width]
                self.refused("width/extent", elf=edit(self.elf, h + 20, at(width)),
                             child=edit(restored, off, new), section_pin={s.name: digest(new)})
        for kind, flags, size in ((1, 6, 2), (1, 6, 0), (8, 3, 2)):
            with self.subTest(kind=kind, size=size):
                self.refused(r"unexpected allocated section \.hidden", elf=hidden_section(self.elf, kind, flags, size))

    def test_redigested_original_stores_and_untouched_bytes(self):
        for key, site, *_ in _LAYOUT:
            with self.subTest(old_sh=key):
                self.refused("wrong old SH", parent=flip(self.parent, site - self.base + 1, 0x30))  # SH -> SW
        pc = 0x84004E28
        bad = jal(pc, 0x840064B4, 0)
        self.refused("reinit acquire A.*got rd=x0", parent=edit(self.parent, pc - self.base, bad),
                     child=edit(self.child, pc - self.base, bad))
        for pc in (0x84004E72, 0x84004F12, 0x84004EDE, 0x84004F02, 0x84004F28, 0x84004E4E,
                   0x84004BAA, 0x840597FE, w26.WINDOW_END, self.base + len(self.child) - 1):
            with self.subTest(pc=hex(pc)):
                self.refused("changed native|unauthorized CODE delta", child=flip(self.child, pc - self.base))

    def test_independent_pins(self):
        for key, why in (("elf_sha256", "ELF digest"), ("parent_code_sha256", "parent CODE digest"),
                         ("child_code_sha256", "child CODE digest")):
            with self.subTest(pin=key), self.assertRaisesRegex(w26.ContractError, why):
                w26.validate_actual(self.elf, self.parent, self.child, code_base=self.base,
                                    pins=replace(self.pins, **{key: "0" * 64}))
        # ELF and CODE re-pinned; the independent C payload pin stays unchanged.
        s = self.sections[".pool_text"]
        self.refused(r"\.pool_text: section digest mismatch", elf=flip(self.elf, s.file_offset),
                     child=flip(self.child, s.vma - self.base))


def boot_fixture(report):
    # Producer-record metadata only; no reset, memory model, or emulation.
    cohort, obs, fills, events = {}, {}, {}, []
    routes = {r.key: r for r in report.routes}
    counts = dict(small=0x4000, regular=0x7000, zero=0x7000)
    getters = [[0x8A, 0x84004ECA], [0x12, 0x84004EEE], [0x1D, 0x84004F2C]]
    reads = [[0x84004F0A, False], [0x84004F16, True]]
    for key, n in counts.items():
        values = [0] * n if key == "zero" else list(range(n))
        fills[key] = (digest(b"".join(struct.pack("<IH", 2 * i, v) for i, v in enumerate(values))),
                      digest(struct.pack(f"<{n}H", *values)))
    for group, pop, put in (("secondary", 0x1C, 0x1D), ("regular", 0x13, 0x14)):
        for side, tag in (("pop", pop), ("put", put)):
            events += [["store", f"{group}-{side}-selector", 4, tag], ["store", f"{group}-{side}-companion", 4, 0]]
    events += [
        ["getter", *getters[0]], ["store", "secondary-pointer", 4, "8a"], ["fill", "small", 0x4000, fills["small"][0]],
        ["store", "secondary-consumer", 2, 0], ["store", "secondary-producer", 2, 0],
        ["getter", *getters[1]], ["store", "regular-pointer", 4, "12"], ["fill", "regular", 0x7000, fills["regular"][0]],
        ["resident", *reads[0]], ["wait", 100, 0x84004F16], ["resident", *reads[1]], ["fill", "zero", 0x7000, fills["zero"][0]],
        ["getter", *getters[2]], ["store", "last-pointer", 4, "1d"],
        ["store", "regular-consumer", 2, 0], ["store", "regular-producer", 2, 0],
    ]
    for side in ("parent", "child"):
        d = report.delta
        code = dict(base=d.code_base, bytes=d.code_file_bytes, sha256=getattr(d, side + "_code_sha256"))
        cohort[side] = dict(pre=dict(code=code), allocated_id_count=2048, descriptor_count=8192)
        loops, sources = {}, []
        for key, (ordered, contents) in fills.items():
            r = routes[key]
            pc = r.site if side == "parent" else r.callee_vma + 4
            loops[key] = dict(halfwords=counts[key], ordered=ordered, contents=contents, rejoin=r.join,
                              all_registers_matched=True, store_pcs=[pc])
            if side == "child":
                sources.append(dict(loop=key, entry=r.callee_vma, link=r.call_pc + 4, count=counts[key]))
        obs[side] = dict(public=[["entry", 0, 0x84004E76, 0x84000170], ["returned", 0, 0x84000170, 0]],
                         reinit_public_entries=0, rejoin_order=list(fills), resident_reads=deepcopy(reads), wait_entries=1,
                         getters=[[arg, link, 0x80001000] for arg, link in getters], sources=sources, loops=loops,
                         pointer_publications_match=True, sequence=deepcopy(events))
    return dict(schema="w26-pool-cold/v1", scope="two-loader-resets/normal-cold/pre-use-pool-initialization",
                pair="1" * 64, physical=False, observer_writes=False, forced_ready=False, cohorts=cohort, initializer=obs)


class ActualLayoutFixtureTests(_Controls, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf, cls.parent, cls.child, cls.pins = actual_fixture()
        cls.base = BASE
        cls.prepare()

    def test_shared_rx_segment_and_profile_separation(self):
        first = 52 + 4 * 32
        elf = edit(edit(self.elf, 44, struct.pack("<H", 5)), first + 16, words(702, 702))
        pins = replace(self.pins, elf_sha256=digest(elf))
        self.assertEqual(w26.validate_actual(elf, self.parent, self.child, code_base=self.base,
                                             pins=pins).delta.changed_bytes, self.report.delta.changed_bytes)
        self.refused("PT_LOAD", elf=edit(elf, first + 4, at(u32(elf, first + 4) + 2)))
        self.refused("PT_LOAD", elf=edit(elf, first + 16, words(704, 704)))
        # Remove the program table reference to isolate the section-profile check.
        bare = edit(edit(self.elf, 28, at(0)), 42, bytes(4))
        with self.assertRaisesRegex(w26.ContractError, "unexpected allocated"):
            w26.inspect_elf(bare)

    def test_redigested_c_symbol_extent_and_saved_frame(self):
        symoff = u32(self.elf, header_at(self.elf, ".symtab") + 16)
        self.refused("w26_index_fill.*recorded extent", elf=edit(self.elf, symoff + 9 * 16 + 8, at(26)))
        s = self.sections[".pool_routes"]
        self.refused("saved frame", elf=flip(self.elf, s.file_offset + 1),
                     child=flip(self.child, s.vma - self.base + 1), section_pin={s.name: digest(flip(s.payload, 1))})

    def test_boot_record_refresh_and_counts(self):
        boot = boot_fixture(self.report)

        def check(record):
            return actual_image.verify_boot(record, pair_sha256="1" * 64, report=self.report)

        counts = check(boot)
        self.assertEqual((counts.fixed_stores, counts.child_c_entries, counts.parent_c_entries), (15, 3, 0))
        self.assertEqual(counts.halfwords, (("small", 16384), ("regular", 28672), ("zero", 28672)))
        with self.assertRaisesRegex(w26.ContractError, "PAIR binding"):
            check(dict(boot, pair="2" * 64))
        edited = deepcopy(boot)
        edited["initializer"]["child"]["sequence"].pop(0)
        with self.assertRaisesRegex(w26.ContractError, "expanded store/fill"):
            check(edited)
        edited = deepcopy(boot)
        edited["initializer"]["child"]["sources"][2]["count"] -= 1
        with self.assertRaisesRegex(w26.ContractError, "source-entry count"):
            check(edited)
        del boot["initializer"]["parent"]["sequence"]
        with self.assertRaisesRegex(w26.ContractError, "partial expanded"):
            check(boot)
        del boot["initializer"]["child"]["sequence"]
        self.assertIsNone(check(boot).fixed_stores)


@unittest.skipUnless(os.environ.get("W26_ACTUAL") == "1", "requires opt-in local W25/W26 artifacts")
class ActualImageTests(_Controls, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = actual_image.actual_inputs()
        cls.elf, cls.parent, cls.child = cls.inputs.elf, cls.inputs.parent_code, cls.inputs.child_code
        cls.base, cls.pins = w26.ACTUAL_CODE_BASE, w26.ACTUAL_PINS
        cls.prepare()

    def test_recorded_counts_and_pins(self):
        self.assertEqual(self.inputs.report, self.report)
        d = self.report.delta
        self.assertEqual((d.code_file_bytes, d.changed_bytes), (1099244, 670))
        self.assertEqual((d.elf_sha256, d.child_code_sha256), (self.pins.elf_sha256, self.pins.child_code_sha256))
        self.assertEqual({name for name, _ in self.inputs.source_file_bytes}, {"fill.c", "pool.ld", "routes.S"})
        self.assertEqual(self.inputs.boot.halfwords, (("small", 16384), ("regular", 28672), ("zero", 28672)))
        self.assertEqual((self.inputs.boot.parent_c_entries, self.inputs.boot.child_c_entries), (0, 3))
        if self.inputs.boot.fixed_stores is not None:
            self.assertEqual(self.inputs.boot.fixed_stores, 15)


if __name__ == "__main__":
    unittest.main()
