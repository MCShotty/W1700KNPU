#!/usr/bin/env python3
"""Compile the r6 accounting code against modeled kernel services under ASan and UBSan.

This entry point needs neither a factory image nor kernel build artifacts.
"""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests/npu")]
from test_host_queue_publication import function, declaration
import tx8_candidate


def driver(folder, spec):
    patch = (ROOT / "firmware/tx8" / tx8_candidate.PPE).read_bytes()
    assert sha256(patch).hexdigest() == spec["ppe_patch_sha256"]
    added = "\n".join(
        line[1:]
        for line in patch.decode().splitlines()
        if line.startswith(("+", " ")) and not line.startswith("+++")
    )
    assert "tx8_claim(ppe, e, &copy, hash, rx_wlan);" in added
    assert "airoha_tx8_migrate(eth->ppe);" in added
    assert '"qdma-probe"' in added
    assert "packets=n/a bytes=n/a source=unavailable" in added
    start = added.index("#define TX8_G0_MASK")
    end = added.index(function(added, "tx8_sample")) + len(function(added, "tx8_sample"))
    (folder / "accounting.inc").write_text(
        declaration(added, "struct", "airoha_tx8_report")
        + "\n"
        + added[start:end]
        + "\n"
        + function(added, "tx8_flow_delta")
    )
    exe = folder / "accounting"
    subprocess.run(
        [
            "gcc",
            "-std=gnu11",
            "-O2",
            "-Wall",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            "-no-pie",
            "-I",
            folder,
            Path(__file__).with_name("qdma.c"),
            "-o",
            exe,
        ],
        check=True,
    )
    return json.loads(subprocess.check_output([exe], cwd=folder))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(driver(Path(folder), tx8_candidate.read_spec(ROOT, "r6")), indent=2))
