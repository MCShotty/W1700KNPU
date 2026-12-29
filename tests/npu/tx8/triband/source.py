"""Rebuild the exact radio sources from two pinned local Git object stores."""

from hashlib import sha256
from pathlib import Path
import subprocess

import tx8_candidate

ROOT = Path(__file__).resolve().parents[4]


def export(repo, revision, folder, *paths):
    folder.mkdir(parents=True)
    with subprocess.Popen(
        ["git", "-C", repo, "archive", revision, *paths], stdout=subprocess.PIPE
    ) as p:
        subprocess.run(["tar", "-x", "-C", folder], stdin=p.stdout, check=True)
        if p.wait():
            raise ValueError(f"Cannot export {revision} from {repo}")


def build(folder, carrier, mt76, spec):
    # Keep the r5 forward-path control on its own radio version. The
    # carrier's 0007 patch supplied the concurrent-band bypass and none of
    # the later TX7 patches changed that function.
    baseline = folder / "before"
    export(mt76, spec["baseline_mt76"], baseline, "mt7996")
    patch = subprocess.check_output(
        ["git", "-C", carrier, "show", spec["carrier"] + ":" + spec["baseline_bypass"]]
    )
    assert sha256(patch).hexdigest() == spec["baseline_bypass_sha256"]
    subprocess.run(["patch", "-p1", "-s", "--batch", "--fuzz=0"], input=patch, cwd=baseline, check=True)
    before = (baseline / "mt7996/main.c").read_text()
    radio = folder / "mt76"
    export(mt76, spec["mt76"], radio)
    for name, key in tx8_candidate.RADIO_PATCHES:
        candidate = ROOT / "firmware/tx8" / name
        assert sha256(candidate.read_bytes()).hexdigest() == spec[key]
        subprocess.run(
            ["patch", "--batch", "--forward", "--fuzz=0", "-s", "-p1", "-i", candidate],
            cwd=radio,
            check=True,
        )
    for name, digest in spec["radio_files"].items():
        if sha256((radio / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Unexpected radio source {name}")
    return radio, before
