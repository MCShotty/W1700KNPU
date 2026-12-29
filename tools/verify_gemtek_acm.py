#!/usr/bin/env python3
"""Run bounded Ghidra data flow on a fresh, read-only factory ELF import."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "research/stock/elf/stock_mt_wifi.ko"
SCRIPT = ROOT / "tools/ghidra/VerifyGemtekAcm.java"


def verify(ghidra, scratch):
    digest = sha256(MODULE.read_bytes()).hexdigest()
    if digest != "40c8f974ad7317776f602c069c009d1f0d5d939d622ccdee275423fad1e35cb0":
        raise ValueError("Unexpected factory Wi-Fi module")
    if any(part.startswith(".") for part in scratch.resolve().parts):
        raise ValueError("Ghidra project directories cannot contain hidden path components")
    with tempfile.TemporaryDirectory(dir=scratch) as folder:
        # A standalone script directory also isolates the Java compiler from
        # unrelated analyzers installed for other Ghidra versions.
        work = Path(folder)
        (work / SCRIPT.name).write_bytes(SCRIPT.read_bytes())
        result = subprocess.run(
            [
                ghidra / "support/analyzeHeadless",
                work,
                "GemtekAcm",
                "-import",
                MODULE,
                "-readOnly",
                "-noanalysis",
                "-max-cpu",
                "2",
                "-scriptPath",
                work,
                "-postScript",
                SCRIPT.name,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=360,
        )
    # Headless Ghidra can exit zero even when a post-script throws an exception.
    log = result.stdout
    rows = re.findall(r"ACM_SITE ([0-9a-fA-F]+) (.+?) \(GhidraScript\)", log)
    if (
        result.returncode
        or "ERROR " in log
        or "out of address spaces" in log
        or "ACM_VERIFIED 11 sites" not in log
        or len(rows) != 11
        or len(dict(rows)) != 11
        or "Import succeeded" not in log
    ):
        raise RuntimeError(f"Incomplete symbolic verification.\n{log[-1700:]}")
    sites = dict(rows)
    if (
        sites.get("00283f40") != "RTMPGetKeyParameter key=BSSACM size=32 trim=1"
        or sites.get("00283f8c") != "mtwf_dbg_prt category=12 level=4 line=1899"
    ):
        raise ValueError("Expected both original call sites with checked arguments")
    version = (ghidra / "Ghidra/application.properties").read_text()
    return dict(
        ghidra=re.search(r"^application.version=(.+)$", version, re.M)[1],
        elf_sha256=digest,
        script_sha256=sha256(SCRIPT.read_bytes()).hexdigest(),
        mode="Read-only ELF import, independent Ghidra symbolic propagation per call",
        error_count=0,
        whole_function_analysis=False,
        sites=sites,
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ghidra-home", type=Path, required=True)
    p.add_argument(
        "--scratch", type=Path, required=True, help="Existing non-hidden parent directory"
    )
    args = p.parse_args()
    print(json.dumps(verify(args.ghidra_home.resolve(), args.scratch.resolve()), indent=2))
