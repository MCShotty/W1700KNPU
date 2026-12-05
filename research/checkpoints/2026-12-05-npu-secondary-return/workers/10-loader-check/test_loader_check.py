"""Synthetic parser/byte checks only; these fixtures are not captured evidence."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import loader_check as v

NC, ND = 1099244, 25728
PLAN = {
    "candidate": ("child", "child", True),
    "corrupt-data-payload": ("child", None, False),
    "mixed-code": ("child", "selected", False),
    "mixed-data": ("selected", "child", False),
    "new-code-parent-data": ("child", "parent", False),
    "parent-code-new-data": ("parent", "child", False),
    "previous": ("parent", "parent", True),
    "repeated": ("child", "child", True),
}


def sha(b):
    return sha256(b).hexdigest()


def receipts(p):
    public = {k: p[k] for k in ("pair", "previous", "source", "observer")}
    public.update(physical=False, raw_data_descriptor_offset=25600,
                  device_io="mocked by checked Linux C harness", cases={})
    for name, (c, d, success) in PLAN.items():
        public["cases"][name] = dict(
            input_code=p[c]["code"], input_data=p[d]["raw_data"] if d else p["damaged_data"],
            copied=p[c]["code"] if success else p["before_code"],
            published_data=p[d]["runtime_data"] if success else p["before_data"],
            measurements=dict(checked_pair=success, published=success, exposed=success, requests=2,
                              copies=2 if success else 0, module_pins=int(success), random_calls=int(success),
                              io_reads=19 if success else 0, io_writes=14 if success else 0,
                              result=0 if success else -22))
    obs = deepcopy(public)
    obs.update(schema=p["schema"], fixture="healthy-initialized-cpu-owned", production_selected=False)
    for name, row in obs["cases"].items():
        row.update(run_id=p["run_ids"][name], before_code=p["before_code"], before_data=p["before_data"],
                   lengths=dict(before_code=NC, input_code=NC, copied=NC,
                                before_data=ND, input_data=ND, published_data=ND))
    return obs, public


class LoaderVerification(unittest.TestCase):
    def setUp(self):
        self.before = dict(before_code=b"x" * NC, before_data=b"y" * ND)
        self.images = {"damaged_data": b"!" * ND}
        self.p = {k: sha(k.encode()) for k in ("pair", "previous", "observer", "source")}
        self.p.update(schema="synthetic-w27-receipt", run_ids={c: "synthetic-" + c for c in PLAN},
                      damaged_data=sha(self.images["damaged_data"]))
        self.p.update({k: sha(x) for k, x in self.before.items()})
        for i, c in enumerate(("child", "parent", "selected")):
            roles = dict(code=bytes([i + 1]) + bytes(NC - 1),
                         raw_data=bytes([i + 4]) * ND, runtime_data=bytes([i + 7]) * ND)
            self.images.update({f"{c}.{k}": data for k, data in roles.items()})
            self.p[c] = {k: sha(data) for k, data in roles.items()}

    def test_matrix_and_typed_counters(self):
        o, s = receipts(v.W26)
        v.verify_geometry(o, s)
        v.verify_outcomes(o, s, v.W26)
        for case, field, bad in (
            ("new-code-parent-data", "input_data", self.p["child"]["raw_data"]),
            ("previous", "input_code", self.p["selected"]["code"]),
            ("repeated", "published_data", self.p["child"]["raw_data"]),
        ):
            with self.subTest(case=case, field=field):
                o, s = receipts(self.p)
                for doc in (o, s):
                    doc["cases"][case][field] = bad
                with self.assertRaisesRegex(ValueError, field):
                    v.verify_outcomes(o, s, self.p)
        for field, bad in (("copies", False), ("io_reads", 1), ("result", 0)):
            with self.subTest(counter=field):
                o, s = receipts(self.p)
                for doc in (o, s):
                    doc["cases"]["mixed-code"]["measurements"][field] = bad
                with self.assertRaisesRegex(ValueError, field):
                    v.verify_outcomes(o, s, self.p)
        o, s = receipts(self.p)
        o["cases"]["repeated"]["run_id"] = o["cases"]["candidate"]["run_id"]
        with self.assertRaisesRegex(ValueError, "run_id"):
            v.verify_outcomes(o, s, self.p)

    def test_relabel_w26_as_w27(self):
        pins = {k: x for k, x in self.p.items() if k not in ("previous", "parent", "selected")}
        w27 = v.w27_profile(pins)
        self.assertEqual(w27["parent"], v.W26["child"])
        self.assertEqual(w27["previous"], v.W26["pair"])
        o, s = receipts(w27)
        v.verify_outcomes(o, s, w27)
        # Even rewriting all labels, IDs and header hashes cannot promote the old outcomes.
        old, summary = receipts(v.W26)
        for doc in (old, summary):
            doc.update({k: w27[k] for k in ("pair", "previous", "observer", "source")})
        old["schema"] = w27["schema"]
        for c, row in old["cases"].items():
            row["run_id"] = w27["run_ids"][c]
        with self.assertRaisesRegex(ValueError, r"candidate\.input_code"):
            v.verify_outcomes(old, summary, w27)
        with self.assertRaisesRegex(ValueError, "aliased cohort"):
            v.w27_profile(dict(pins, child=v.W26["child"]))

    def test_success_cannot_be_preloaded(self):
        for before, target in (("before_code", "code"), ("before_data", "runtime_data")):
            with self.subTest(buffer=target):
                p = dict(self.p, **{before: self.p["child"][target]})
                o, s = receipts(p)  # all receipts and pins agree, and counters claim success
                with self.assertRaisesRegex(ValueError, "unchanged"):
                    v.verify_outcomes(o, s, p)

    def test_geometry_and_rx_checks(self):
        o, s = receipts(self.p)
        v.verify_geometry(o, s)
        o["cases"]["candidate"]["lengths"]["input_data"] = 25600
        v.verify_outcomes(o, s, self.p)  # outcome agreement isn't geometry evidence
        with self.assertRaisesRegex(ValueError, "input_data"):
            v.verify_geometry(o, s)
        r = deepcopy(v.ORDERING)
        v.verify_ordering(r)
        r["second_fence"] = r["owner_store"]
        with self.assertRaisesRegex(ValueError, "second_fence"):
            v.verify_ordering(r)
        self.assertFalse(v.verify_rx_bytes(self.images)["body_sha_recomputed"])
        idx = 0x54032
        code = self.images["child.code"]
        self.images["child.code"] = code[:idx] + b"\xff" + code[idx + 1:]
        with self.assertRaisesRegex(ValueError, "RX span differs"):
            v.verify_rx_bytes(self.images)

    def test_actual_images(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = {k: k + ".bin" for k in self.images}
            for k, data in self.images.items():
                (root / paths[k]).write_bytes(data)
            self.assertEqual(v.verify_images(self.p, paths, root), self.images)
            paths["child.runtime_data"] = paths["child.raw_data"]  # correct length, wrong class
            with self.assertRaisesRegex(ValueError, r"runtime_data.*SHA-256"):
                v.verify_images(self.p, paths, root)

    def test_whole_snapshots(self):
        o, _ = receipts(self.p)
        guards = {"code": ["aabb", "cc"], "data": ["11", "2233"]}
        manifest = dict(guards=guards, runs={})
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("candidate", "mixed-data"):
                rid = o["cases"][name]["run_id"]
                entries = manifest["runs"][rid] = {}
                for before, after, kind, role in (
                    ("before_code", "copied", "code", "child.code"),
                    ("before_data", "published_data", "data", "child.runtime_data"),
                ):
                    old = self.before[before]
                    new = self.images[role] if name == "candidate" else old
                    lead, trail = map(bytes.fromhex, guards[kind])
                    for field, data in ((before, old), (after, new)):
                        entries[field] = rid + "." + field
                        (root / entries[field]).write_bytes(lead + data + trail)
            self.assertEqual(v.verify_snapshots(manifest, root, o, self.images), sorted(manifest["runs"]))
            success = manifest["runs"][self.p["run_ids"]["candidate"]]
            denial = manifest["runs"][self.p["run_ids"]["mixed-data"]]
            pre, post = (root / success[k] for k in ("before_code", "copied"))
            good = post.read_bytes()
            post.write_bytes(pre.read_bytes())  # unchanged actual success buffer despite good receipt
            with self.assertRaisesRegex(ValueError, r"copied.*SHA-256"):
                v.verify_snapshots(manifest, root, o, self.images)
            post.write_bytes(good)
            a, b = (root / denial[k] for k in ("before_data", "published_data"))
            correct = a.read_bytes()
            for wrong, error in ((b"\xff" + correct[1:], "guard mismatch"),
                                 (correct[:1] + b"\xff" + correct[2:], "SHA-256 mismatch")):
                a.write_bytes(wrong)
                b.write_bytes(wrong)  # identical before/after, but wrong guard or payload
                with self.assertRaisesRegex(ValueError, error):
                    v.verify_snapshots(manifest, root, o, self.images)

    def test_duplicate_json_key(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "duplicate.json"
            path.write_text('{"cases":{"a":0,"a":1}}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                v.read_json(path)


if __name__ == "__main__":
    unittest.main()
