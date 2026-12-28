"""Rebuild the exact radio sources from two pinned local Git object stores."""

from hashlib import sha256
import json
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
    lock = json.loads((ROOT / "firmware/source-lock.json").read_bytes())
    subdir = "package/kernel/mt76/patches"
    base = folder / "carrier"
    radio = folder / "mt76"
    export(carrier, lock["openwrt"]["base"], base, subdir)
    export(mt76, lock["mt76"], radio)
    overlay = ROOT / "firmware/overlay/openwrt" / subdir
    pins = {row["path"]: row["sha256"] for row in lock["openwrt"]["changed_files"]}
    patches = list((base / subdir).glob("*.patch"))
    for path in overlay.glob("*.patch"):
        assert sha256(path.read_bytes()).hexdigest() == pins[f"{subdir}/{path.name}"]
        if path.name not in dict(tx8_candidate.RADIO_PATCHES):
            patches.append(path)
    assert len(patches) == 17
    for path in sorted(patches, key=lambda p: p.name):
        subprocess.run(
            ["patch", "--batch", "--forward", "--fuzz=2", "-s", "-p1", "-i", path],
            cwd=radio,
            check=True,
        )
    before = (radio / "mt7996/main.c").read_text()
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
