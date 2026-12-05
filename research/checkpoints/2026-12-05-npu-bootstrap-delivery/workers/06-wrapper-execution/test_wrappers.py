"""Synthetic local records in the provider schema; no request is ever sent."""

import hashlib
import json
import struct
import unittest

import wrappers as w

# Independent fixture table: API, name, entry, size, load width, JAL PC, native target.
ROSTER = (
    (18, "band0", 0x8400ff88, 20, 1, 0x8400ff90, 0x8400dcc0),
    (32, "txcheck", 0x8400fb84, 48, 4, 0x8400fba6, 0x8400e30e),
    (8, "pkt", 0x8400febe, 18, 4, 0x8400fec4, 0x8400dbbe),
    (23, "txpkt", 0x8400fb2e, 18, 4, 0x8400fb34, 0x8400e2bc),
    (7, "ba", 0x8400feac, 18, 4, 0x8400feb2, 0x8400dc0e),
    (12, "force", 0x8400ff0c, 20, 1, 0x8400ff14, 0x8400dace),
)
BASE = 0x84000000
SIDES = ("parent", "child")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def jal(pc, target, rd=1):
    d = (target - pc) & 0x1fffff
    return 0x6f | (rd << 7) | ((d & 0x100000) << 11) | ((d & 0x7fe) << 20) | ((d & 0x800) << 9) | (d & 0xff000)


def put(code, pc, *ops):
    # These arrays consist only of synthetic test sites and zero padding. Not executable images.
    data = b"".join(value.to_bytes(size, "little") for size, value in ops)
    off = pc - BASE
    code[off:off + len(data)] = data


class Fixture:
    def __init__(self):
        p, c = bytearray(0x5c800), bytearray(0x5c800)
        self.code = dict(parent=p, child=c)
        self.pcs = {"w29_read_byte": 0x8405c400, "w29_read_word": 0x8405c410}
        self.pcs.update({f"w29_{r[1]}_route": 0x8405c000 + 0x80*i for i, r in enumerate(ROSTER)})
        self.pair = canonical({"build": {"symbols": {k: {"pc": v} for k, v in self.pcs.items()}}})
        self.report = dict(schema="w29-provider/v1", scope="normal-only/relocated-provider/checked-RV32/six-SET-replies",
                           pair=sha(self.pair), source_lock=sha(b"test scope"), cohorts={}, physical=False,
                           observer_writes=False, fixture_sequence_sent=False)
        self.samples = {s: {} for s in SIDES}
        for side in SIDES:
            self.report["cohorts"][side] = dict(requests=[], timeline=[], host=dict(
                frames=[], host_entry="airoha_npu_wlan_init_session", endpoint_entered=False,
                simulated_kernel_services=True))
        put(c, self.pcs["w29_read_byte"], (4, 0x00854503))
        put(c, self.pcs["w29_read_word"], (2, 0x4508))
        for i, (api, name, entry, size, width, call, impl) in enumerate(ROSTER):
            route = self.pcs[f"w29_{name}_route"]
            reader = self.pcs["w29_read_byte" if width == 1 else "w29_read_word"]
            put(c, route + 8, (4, jal(route + 8, reader)))
            diag = api == 32
            if diag:
                put(p, entry, (2, 0x1141), (2, 0xc422), (4, 0x0be00613), (2, 0x842a), (4, 0xd597),
                    (4, 0x52658593), (4, 0xd517), (4, 0x6ae50513), (2, 0xc606),
                    (4, jal(0x8400fba0, 0x840048f4)), (2, 0x4408))
            else:
                load = (4, 0x00854503) if width == 1 else (2, 0x4508)
                put(p, entry, load, (2, 0x1141), (2, 0xc606))
            link = call + 4
            tail = [(2, 0x40b2)] + ([(2, 0x4422)] if diag else []) + [(2, 0x4505), (2, 0x0141), (2, 0x8082)]
            put(p, call, (4, jal(call, impl)), *tail)
            off = entry - BASE
            c[off:off + size] = p[off:off + size]
            if diag:
                put(c, 0x8400fba4, (2, 0x8522), (4, jal(call, route)))
            else:
                put(c, entry, (4, jal(entry, route, 0)))

            pc, n, operand = BASE + 0x400 + 4*i, 4, entry
            if api == 8:
                n, word, operand = 2, 0x9782, entry | 1  # c.jalr a5, clear low bit of target
            elif api == 23:
                word, operand = (0xff4 << 20) | (15 << 15) | 0xe7, entry + 13  # jalr ra,-12(a5)
            elif api == 12:
                pc, n, word = entry - 32, 2, 0x2005  # RV32 c.jal +32
            else:
                word = jal(pc, entry)
            serial, ret, resume, sp = i + 2, entry + size - 2, pc + n, 0x41800000 - i*16
            header, payload, local = 0x70000123, 0xdbca98e1 - i, 0x41008040
            wire = struct.pack("<3I", header, api, payload)
            wire_hash, load_hash = sha(wire), sha(wire[8:8 + width])
            for side in SIDES:
                put(self.code[side], pc, (n, word))
                x = self.report["cohorts"][side]
                row = dict(api=api, name=name, serial=serial, bytes=12, request=wire_hash, flags=7,
                           reply=wire_hash, snapshot=wire_hash, cuts={}, ret_target=resume,
                           dispatch=dict(pc=pc, word=word, size=n, target=entry, link=resume, sp=sp))
                x["requests"].append(row)
                x["host"]["frames"].append(dict(api=api, serial=serial, bytes=12, request=wire_hash,
                                                flags=7, reply=wire_hash, header=header, host_service_link=0xffff000010004004))
                x["timeline"].extend([["submit", api, serial], ["reply", api, serial]])
                load_pc = reader if side == "child" else 0x8400fba4 if diag else entry
                row["loads"] = [dict(pc=load_pc, offset=8, width=width, value_sha256=load_hash)]
                events = [["public-irq", BASE + 0x30b2, BASE + 0x3abc], ["binding", BASE + 0x400, BASE + 0x50],
                          ["dispatch", pc, resume], ["wrapper", entry, resume]]
                if diag:
                    events += [["pre-diagnostic-call", 0x8400fba0, 0x8400fba4], ["pre-diagnostic-link", 0x8400fba4, 0x8400fba4]]
                if side == "child":
                    events += [["C-reader", reader, route + 12]]
                events += [["value-read", load_pc, width], ["implementation", impl, link]]
                if diag:
                    events += [["resident-store", 0x8400e320, sha(b"test resident observation")]]
                row["events"] = events + [["implementation-link", link, link], ["wrapper-ret", ret, resume],
                                          ["binding-link", resume, resume, 1]]
                entry_g = [0] + list(range(101, 132))
                entry_g[1], entry_g[2], entry_g[10], entry_g[15] = resume, sp, local, operand
                impl_g = entry_g.copy()
                impl_g[1], impl_g[2], impl_g[10] = link, sp - 16, int.from_bytes(wire[8:8 + width], "little")
                if diag:
                    impl_g[8], impl_g[11] = local, 0x8401d0b4
                link_g = impl_g.copy()
                link_g[5], link_g[10] = 99, 0x33
                ret_g = link_g.copy()
                ret_g[1], ret_g[2], ret_g[8], ret_g[10] = resume, sp, entry_g[8], 1
                self.samples[side][name] = {"wrapper": entry_g, "implementation": impl_g, "implementation-link": link_g,
                                            "wrapper-ret": ret_g, "binding-link": ret_g.copy()}
                for tag in self.samples[side][name]:
                    self.project(side, i, tag)

    def row(self, side, i):
        return self.report["cohorts"][side]["requests"][i]

    def project(self, side, i, cut):
        g = self.samples[side][ROSTER[i][1]][cut]
        self.row(side, i)["cuts"][cut] = dict(gpr=sha(struct.pack("<32I", *g)), ra=g[1], sp=g[2])

    def change_regs(self, i, cut, index, value, sides=SIDES):
        for side in sides:
            self.samples[side][ROSTER[i][1]][cut][index] = value
            self.project(side, i, cut)

    def outer(self):
        return canonical(dict(self.report, register_capture=sha(canonical(self.samples))))

    def verify(self, *, projections=False, pinned=False, inline=False):
        raw = b"W29_PROVIDER " + canonical(dict(self.report, samples=self.samples)) + b"\n" if inline else self.outer()
        return w.verify(raw, self.pair, self.code["parent"], self.code["child"],
                        registers=None if projections or inline else canonical(self.samples),
                        delivery_sha256=sha(raw) if pinned else None)


class WrappersTest(unittest.TestCase):
    def test_six_export_and_inline(self):
        f = Fixture()
        for inline in (False, True):
            r = f.verify(inline=inline)
            self.assertEqual(r["wrappers"], 6)
            self.assertEqual(r["register_comparison"], "full-vectors")
            self.assertEqual(r["public_abi"], "captured-register-checks")
            self.assertEqual(r["observer_writes"], "declared-false; not audited")
            self.assertIn("body not classified", r["txcheck_diagnostic"])

    def test_projection_pin_is_required_and_exact(self):
        f = Fixture()
        with self.assertRaisesRegex(w.VerificationError, "independent DELIVERY"):
            f.verify(projections=True)
        r = f.verify(projections=True, pinned=True)
        self.assertEqual(r["register_comparison"], "pinned-projections")
        self.assertEqual(r["public_abi"], "observable-links-stack-and-result-only")
        raw = f.outer()
        with self.assertRaisesRegex(w.VerificationError, "DELIVERY pin mismatch"):
            w.verify(raw + b"\n", f.pair, *f.code.values(), delivery_sha256=sha(raw))
        with self.assertRaisesRegex(w.VerificationError, "does not join this PAIR"):
            w.verify(raw, f.pair + b"\n", *f.code.values(), delivery_sha256=sha(raw))

    def test_no_credit_for_a_malformed_static_site(self):
        edits = (
            ("parent", 0x8400ff88, 4, 0x00850503),              # lb, not lbu
            ("parent", 0x8400fec0, 2, 0x0001),                  # lost displaced stack decrement
            ("child", 0x8400fba4, 2, 0x8502 | (11 << 2)),       # a1, not the saved s0
            ("child", 0x8400fba0, 4, jal(0x8400fba0, 0x840048f8)),
            ("child", 0x8400fba6, 4, jal(0x8400fba6, 0x8400e30e)),  # old direct JAL is not W29
            ("child", 0x8400fece, 2, 0x0001),                  # no real ret
            ("child", 0x8405c408 - 8, 4, 0x00850503),          # C byte reader must be unsigned
        )
        for side, pc, size, value in edits:
            with self.subTest(side=side, pc=hex(pc)):
                f = Fixture()
                put(f.code[side], pc, (size, value))
                with self.assertRaisesRegex(w.VerificationError, "unexpected (instruction|JAL)"):
                    f.verify()

    def test_dispatch_has_to_link_in_the_image_and_use_its_operand(self):
        f = Fixture()
        put(f.code["parent"], BASE + 0x400, (4, jal(BASE + 0x400, 0x8400ff88, 0)))
        with self.assertRaisesRegex(w.VerificationError, "dispatch CODE"):
            f.verify()
        f = Fixture()
        f.change_regs(2, "wrapper", 15, 0x8400fec0)
        with self.assertRaisesRegex(w.VerificationError, "indirect dispatch operand"):
            f.verify()

    def test_exactly_one_right_load_on_the_ordered_path(self):
        for change in ("duplicate", "missing", "width", "offset", "before-diagnostic", "wrong-link", "wrong-target"):
            with self.subTest(change=change):
                f = Fixture()
                r = f.row("child", 1)
                e = {v[0]: v for v in r["events"]}
                if change == "duplicate":
                    r["loads"].append(dict(r["loads"][0]))
                elif change == "missing":
                    r["loads"].clear()
                elif change == "width":
                    r["loads"][0]["width"] = 1
                elif change == "offset":
                    r["loads"][0]["offset"] = 4
                elif change == "before-diagnostic":
                    r["events"].remove(e["value-read"])
                    r["events"].insert(r["events"].index(e["pre-diagnostic-link"]), e["value-read"])
                elif change == "wrong-link":
                    e["implementation"][2] -= 2
                else:
                    e["implementation"][1] += 2
                with self.assertRaises(w.VerificationError):
                    f.verify()

    def test_scope_and_captured_frame_join(self):
        for key in ("physical", "observer_writes", "fixture_sequence_sent"):
            f = Fixture()
            f.report[key] = True
            with self.assertRaisesRegex(w.VerificationError, key):
                f.verify()
        f = Fixture()
        f.row("parent", 4)["serial"] += 1
        with self.assertRaisesRegex(w.VerificationError, "serial"):
            f.verify()
        f = Fixture()
        f.row("parent", 4)["snapshot"] = sha(b"different synthetic snapshot")
        with self.assertRaisesRegex(w.VerificationError, "snapshot/frame/reply"):
            f.verify()

    def test_native_a0_checks_byte_zero_extension_and_word_snapshot(self):
        f = Fixture()
        f.change_regs(0, "implementation", 10, 0xffffffe1)
        with self.assertRaisesRegex(w.VerificationError, "native a0"):
            f.verify()
        f = Fixture()
        for side in SIDES:
            f.report["cohorts"][side]["host"]["frames"][2]["header"] ^= 1
        with self.assertRaisesRegex(w.VerificationError, "word does not match snapshot digest"):
            f.verify()

    def test_equal_vectors_do_not_imply_public_abi(self):
        edits = ((2, "implementation", 2, 0x417fffe0, "RA/SP"),  # entry SP, no -16
                 (2, "implementation-link", 1, 0x8400fec6, "RA/SP"),
                 (1, "implementation", 8, 0x8401d244, "s0 source"),
                 (1, "wrapper-ret", 8, 0x41008040, "not restored"),
                 (1, "binding-link", 10, 0, "handled a0"))
        for i, cut, reg, value, why in edits:
            with self.subTest(cut=cut, reg=reg):
                f = Fixture()
                f.change_regs(i, cut, reg, value)
                w.compare_registers(f.report, f.samples)  # both images have the same bug
                with self.assertRaisesRegex(w.VerificationError, why):
                    f.verify()

    def test_public_abi_does_not_imply_full_gpr_or_projection_equality(self):
        f = Fixture()
        f.change_regs(4, "implementation-link", 5, 123456, ("child",))  # caller-saved t0
        w.check_public_abi(f.report, f.samples)
        with self.assertRaisesRegex(w.VerificationError, r"GPRs at indices \[5\]"):
            f.verify()
        with self.assertRaisesRegex(w.VerificationError, "different register projections"):
            f.verify(projections=True, pinned=True)

    def test_sidecar_and_each_little_endian_vector_bind_separately(self):
        f = Fixture()
        raw = f.outer()
        f.change_regs(0, "wrapper", 5, 789, ("child",))
        with self.assertRaisesRegex(w.VerificationError, "register_capture mismatch"):
            w.verify(raw, f.pair, *f.code.values(), registers=canonical(f.samples))
        f = Fixture()
        g = f.samples["parent"]["band0"]["wrapper"]
        f.row("parent", 0)["cuts"]["wrapper"]["gpr"] = sha(struct.pack(">32I", *g))
        with self.assertRaisesRegex(w.VerificationError, "vector does not bind to cut"):
            f.verify()


if __name__ == "__main__":
    unittest.main()
