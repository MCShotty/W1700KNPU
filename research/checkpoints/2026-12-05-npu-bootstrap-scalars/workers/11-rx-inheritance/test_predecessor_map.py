"""Regression for the exact W25-W28 sibling PAIR maps on the default path."""
import json
import os
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import inherit


ID_RETURN = "2026-12-05-npu-id-return"
SECONDARY_RETURN = "2026-12-05-npu-secondary-return"
POOL_SETUP = "2026-12-05-npu-pool-setup"
# Independent expectations from s12:36-52, s11:62-92, s10:33-52, s9:72-93.
EXPECTED_RANGES = {
    ID_RETURN: {
        ".return_hook": (2214611882, 4),
        ".return_select": (2214956032, 24),
        ".return_text": (2214956056, 78),
    },
    "2026-12-05-npu-pool-init": {
        ".hook_regular": (2214612726, 4),
        ".hook_reset": (2214612546, 4),
        ".hook_small": (2214612690, 4),
        ".hook_zero": (2214612766, 4),
        ".pool_routes": (2214957056, 644),
        ".pool_text": (2214957700, 58),
    },
    SECONDARY_RETURN: {
        ".put_hook": (2214612258, 4),
        ".put_select": (2214959104, 28),
        ".put_text": (2214959132, 56),
    },
    POOL_SETUP: {
        ".setup_leaf": (2214612172, 66),
        ".setup_builder": (2214612598, 212),
        ".setup_routes": (2214965248, 952),
        ".setup_text": (2214966200, 82),
    },
}


class PredecessorMapTests(unittest.TestCase):
    def test_exact_ranges_from_assigned_siblings(self):
        islands = inherit.check()["inherited_islands"]
        ranges = {
            owner: {name: (info["pc"], info["bytes"]) for name, info in sections.items()}
            for owner, sections in islands.items() if owner != inherit.W29_OWNER
        }
        self.assertEqual(ranges, EXPECTED_RANGES)

    def test_default_path_rejects_mismatched_or_missing_reports(self):
        source = Path(os.environ["W30_HERE"])
        cases = (
            (POOL_SETUP, ".setup_leaf", None, r"incorrect section inventory"),
            (POOL_SETUP, ".setup_routes", {"sha256": "0" * 64},
             r"build\.sections\['\.setup_routes'\]\.sha256"),
            (POOL_SETUP, ".setup_routes", {"bytes": 950},
             r"\.setup_routes: parent section hash mismatch"),
            # Aligned PC of another four-byte hook with a different pinned hash.
            (SECONDARY_RETURN, ".put_hook", {"pc": EXPECTED_RANGES[ID_RETURN][".return_hook"][0]},
             r"\.put_hook: parent section hash mismatch"),
        )
        # Change only temporary copies of receipts; CODE stays on its assigned paths.
        with TemporaryDirectory() as tmp:
            home = Path(tmp) / "w30"
            home.mkdir()
            for name in ("ORDERING.json", "PAIR.json", "PRODUCTION.json"):
                copyfile(source / name, home / name)
            reports = {}
            for owner in EXPECTED_RANGES:
                path = home.parent / owner / "PAIR.json"
                path.parent.mkdir()
                copyfile(source.parent / owner / "PAIR.json", path)
                reports[owner] = path

            with patch.dict(os.environ, {"W30_HERE": str(home)}):
                for owner, name, change, error in cases:
                    with self.subTest(owner=owner, name=name, change=change):
                        path = reports[owner]
                        original = path.read_bytes()
                        report = json.loads(original)
                        sections = report["build"]["sections"]
                        if change is None:
                            del sections[name]
                        else:
                            sections[name].update(change)
                        try:
                            path.write_text(json.dumps(report), encoding="utf-8")
                            with self.assertRaisesRegex(inherit.InheritanceError, error):
                                inherit.check()
                        finally:
                            path.write_bytes(original)

                reports[POOL_SETUP].unlink()
                with self.assertRaisesRegex(inherit.InheritanceError, r"pool-setup/PAIR\.json: cannot read report"):
                    inherit.check()


if __name__ == "__main__":
    unittest.main()
