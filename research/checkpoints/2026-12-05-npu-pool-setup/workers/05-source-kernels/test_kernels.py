import contextlib
import io
import json
import os
from pathlib import Path
import random
import struct
import tempfile
import unittest

from kernels import Case, Image, Mismatch, Observation, Store, hosted_observations, main, verify


def sample(gp=0x10002000, values=(0x89ABCDEF, 0x80000001, 0xFEDCBA98)):
    return Case("cold", gp, values, Image(bytes(range(56)), bytes(range(0x80, 0x9C))))


def native_fixture(case):
    # Independent fixture: offsets from the starts of the full images, not the oracle table.
    descriptors = ((0, 0x04, 4, 28), (0, 0x08, 4, 0), (0, 0x10, 4, 29), (0, 0x14, 4, 0),
                   (0, 0x20, 4, 19), (0, 0x24, 4, 0), (0, 0x2C, 4, 20), (0, 0x30, 4, 0))
    if case.mode == "cold":
        small, regular, final = case.values
    else:
        small = regular = final = case.values[0] if case.values else 0
    stages = (("boot", descriptors),
              ("small_ptr", ((1, 0x0C, 4, small),)),
              ("small_clear", ((0, 0x0C, 2, 0), (1, 0x04, 2, 0))),
              ("regular_ptr", ((1, 0x08, 4, regular),)),
              ("finish", ((0, 0x28, 4, final), (0, 0x1C, 2, 0), (1, 0x18, 2, 0))))
    if case.mode == "stand":
        stages = (("stand", descriptors),)
    elif case.mode != "cold":
        stages = tuple(row for row in stages if row[0] == case.mode)
    bases = (0x3E901B98, case.gp + 0x7D4)
    buffers = [bytearray(part) for part in case.before]
    observed = []
    for site, rows in stages:
        writes = []
        for window, offset, width, v in rows:
            writes.append(Store(bases[window] + offset, width, v))
            struct.pack_into("<H" if width == 2 else "<I", buffers[window], offset, v)
        observed.append(Observation(site, tuple(writes), Image(*map(bytes, buffers))))
    return tuple(observed)


def replace_stage(observed, index, **changes):
    return observed[:index] + (observed[index]._replace(**changes),) + observed[index + 1:]


class OracleTests(unittest.TestCase):
    def test_cold_with_variable_gp_values_and_prefill(self):
        rng = random.Random(84004)
        gps = [0, 0x10002000, 0x50001000, 0xFFFFF810]
        gps.extend(rng.randrange(1 << 24) * 4 for _ in range(24))
        for i, gp in enumerate(gps):
            values = ((0, 0xFFFFFFFF, 0x80000001) if i == 0
                      else tuple(rng.getrandbits(32) for _ in range(3)))
            image = Image(rng.randbytes(56), rng.randbytes(28))
            case = Case("cold", gp, values, image)
            with self.subTest(gp=gp):
                stages = verify(case, native_fixture(case))["stages"]
                self.assertEqual([len(s["fields"]) for s in stages], [8, 1, 2, 1, 3])
                self.assertEqual([f["address"] for f in stages[4]["fields"]],
                                 [0x3E901BC0, 0x3E901BB4, gp + 0x7EC])
                self.assertEqual({f["role"] for s in stages for f in s["fields"]},
                                 {"descriptor-id", "descriptor-zero", "pointer",
                                  "fixed-cursor", "gp-cursor"})

    def test_standalone_and_single_sites(self):
        for site, values in (("stand", ()), ("boot", ()), ("small_ptr", (0,)),
                             ("small_clear", ()), ("regular_ptr", (0xABC00001,)),
                             ("finish", (0xFFFFFFFF,))):
            case = sample()._replace(mode=site, values=values)
            observed = native_fixture(case)
            with self.subTest(site=site):
                self.assertEqual(verify(case, observed)["stages"][0]["site"], site)
                if site == "stand":
                    self.assertEqual(observed[0].after.relative, case.before.relative)
                    self.assertEqual(observed[0].after.fixed[0x0C:0x10], case.before.fixed[0x0C:0x10])
                    with self.assertRaisesRegex(Mismatch, "expected site stand"):
                        verify(case, replace_stage(observed, 0, site="boot"))

    def test_written_equal_and_partially_changed_fields(self):
        case = sample()
        settled = native_fixture(case)[-1].after
        case = case._replace(before=settled)
        observed = native_fixture(case)
        report = verify(case, observed)
        self.assertEqual(report["net_changed_bytes"], [])
        for stage in report["stages"]:
            self.assertTrue(stage["fields"])
            self.assertEqual(stage["changed_fields"], [])
            self.assertTrue(all(not f["changed"] for f in stage["fields"]))
        with self.assertRaisesRegex(Mismatch, "small_ptr write count"):
            verify(case, replace_stage(observed, 1, writes=()))

        fixed, relative = map(bytearray, settled)
        fixed[0x0D] ^= 0x80
        relative[0x0E] ^= 0x40
        case = case._replace(before=Image(bytes(fixed), bytes(relative)))
        stages = verify(case, native_fixture(case))["stages"]
        self.assertEqual([s["changed_fields"] for s in stages],
                         [[], [case.gp + 0x7E0], [0x3E901BA4], [], []])
        self.assertEqual(stages[1]["changed_bytes"], [[case.gp + 0x7E2, 0xEB, 0xAB]])
        self.assertEqual(stages[2]["changed_bytes"], [[0x3E901BA5, 0x80, 0]])
        self.assertEqual(stages[2]["fields"][0]["before"], 0x8000)

    def test_exact_trace_even_when_snapshots_are_correct(self):
        case = sample()
        observed = native_fixture(case)
        for i, stage in enumerate(observed):
            for j, write in enumerate(stage.writes):
                width = 4 if write.width == 2 else 2
                for bad in (write._replace(width=width, value=write.value & ((1 << (8 * width)) - 1)),
                            write._replace(value=write.value ^ 1)):
                    with self.subTest(site=stage.site, write=write, bad=bad):
                        wrong = stage.writes[:j] + (bad,) + stage.writes[j + 1:]
                        with self.assertRaisesRegex(Mismatch, "write #"):
                            verify(case, replace_stage(observed, i, writes=wrong))
            if len(stage.writes) > 1:
                with self.assertRaisesRegex(Mismatch, "write #"):
                    verify(case, replace_stage(observed, i, writes=stage.writes[::-1]))
        with self.assertRaisesRegex(Mismatch, "expected site small_clear"):
            verify(case, observed[:2] + (observed[3], observed[2], observed[4]))

        gp = case.gp
        for i, j, address in ((1, 0, gp + 0x7DC), (2, 0, gp + 0x7D8), (2, 1, 0x3E901BA4),
                              (3, 0, gp + 0x7E0), (4, 0, gp + 0x7E4), (4, 2, 0x3E901BB4)):
            writes = list(observed[i].writes)
            writes[j] = writes[j]._replace(address=address)
            with self.assertRaisesRegex(Mismatch, "write #"):
                verify(case, replace_stage(observed, i, writes=tuple(writes)))
        tail = observed[-1]
        extra = Store(gp + 0x7EE, 2, int.from_bytes(tail.after.relative[-2:], "little"))
        with self.assertRaisesRegex(Mismatch, "finish write count"):
            verify(case, replace_stage(observed, 4, writes=tail.writes + (extra,)))

    def test_exact_images_including_unchanged_neighbors(self):
        case = sample()
        observed = native_fixture(case)
        for i, window, offset in ((0, 0, 0), (0, 0, 0x34), (0, 1, 0x0C), (1, 1, 0x10),
                                  (2, 0, 0x0E), (2, 1, 0x06), (3, 1, 0x08),
                                  (4, 0, 0x1E), (4, 1, 0x1A)):
            after = [bytearray(part) for part in observed[i].after]
            after[window][offset] ^= 0x80
            address = (0x3E901B98, case.gp + 0x7D4)[window] + offset
            with self.subTest(site=observed[i].site, address=hex(address)):
                with self.assertRaisesRegex(Mismatch, f"SRAM byte {address:#010x}"):
                    verify(case, replace_stage(observed, i, after=Image(*map(bytes, after))))

    def test_reject_bad_layout_or_input(self):
        case = sample()
        for gp in (1, -4, True, 0xFFFFF814, 0x3E901B98 - 0x7D4, 1 << 32):
            with self.subTest(gp=gp), self.assertRaisesRegex(ValueError, "gp"):
                verify(case._replace(gp=gp), ())
        for values in ((1, 2), (1, 2, True), (1, 2, 1 << 32)):
            with self.assertRaisesRegex(ValueError, "u32 value"):
                verify(case._replace(values=values), ())
        with self.assertRaisesRegex(ValueError, "SRAM image"):
            verify(case._replace(before=Image(b"", case.before.relative)), ())

    def test_local_capture_entry_point(self):
        case = sample()

        def wire(image):
            return dict(fixed=image.fixed.hex(), relative=image.relative.hex())

        payload = dict(mode=case.mode, gp=case.gp, values=case.values, before=wire(case.before),
                       stages=[dict(site=o.site, writes=o.writes, after=wire(o.after))
                               for o in native_fixture(case)])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main([str(path)]), 0)
            self.assertEqual(json.loads(out.getvalue())["stages"][-1]["site"], "finish")
            payload["stages"][2]["writes"] = list(reversed(payload["stages"][2]["writes"]))
            path.write_text(json.dumps(payload), encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main([str(path)]), 1)
            self.assertIn("small_clear write #1", err.getvalue())

    @unittest.skipUnless(os.environ.get("W28_HOSTED_LIB"), "optional local W28_HOSTED build")
    def test_hosted_c_against_fixture_and_oracle(self):
        cases = (sample(), sample(0xFFFFF810, (0xFFFFFFFF, 0, 0x80000001)),
                 sample()._replace(mode="stand", values=()),
                 sample()._replace(before=native_fixture(sample())[-1].after))
        for case in cases:
            with self.subTest(mode=case.mode, gp=case.gp):
                observations = hosted_observations(os.environ["W28_HOSTED_LIB"], case)
                self.assertEqual(observations, native_fixture(case))
                verify(case, observations)


if __name__ == "__main__":
    unittest.main()
