"""Compare the native sanitized MLO policy with a static AArch64 build under QEMU.

Uses the pinned mt76 driver extracts and the 250 Hz model in mlo.c. No stock
firmware, physical network devices or hardware throughput assumptions are used.
Use air_kernel.py for the actual Kbuild selector and 100 Hz timer path.
"""

import argparse
import json
import random
import struct
import subprocess
import sys
import tempfile
from hashlib import sha256
from itertools import permutations
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests/npu"), str(HERE.parent)]
import interactive
import mlo
import tx8_candidate

RUNNER = r"""
#include <stdio.h>
#include "mlo.c"

int main(void)
{
    uint32_t input[6];
    size_t n;

    assert(exercise() == 8192);
    assert(exercise_air() == 12288);
    assert(exercise_trials() == 816);
    assert(exercise_latency() == 169);
    assert(exercise_fade() == 15);
    while ((n = fread(input, 1, sizeof(input), stdin)) != 0) {
        if (n != sizeof(input))
            return 1;
        if (input[0] == 0) {
            if (input[1] > 2 || input[2] > 2 || input[1] == input[2] || input[3] > 255)
                return 2;
            latency_pair(input[1], input[2], input[3]);
        } else {
            if (input[0] != 1 || input[2] > 7)
                return 3;
            int band = latency_select(input[1], input[2], input[3], input[4], input[5]);
            if (band < 0 || band > 2 || putchar(band) == EOF)
                return 4;
        }
    }
    return ferror(stdin) || fflush(stdout);
}
"""


def replay(tree, compiler, cflag, emulator):
    spec = tx8_candidate.read_spec(ROOT, "r6")
    for name, digest in spec["radio_files"].items():
        if sha256((tree / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Unexpected r6 radio source {name}")
    patch = ROOT / "firmware/tx8" / tx8_candidate.HOSTAPD
    if sha256(patch.read_bytes()).hexdigest() != spec["hostapd_patch_sha256"]:
        raise ValueError("Unexpected hostapd decoder source")

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        native = mlo.compile_selector(tree, work)
        binary = work / "selector"
        args = [
            compiler,
            *cflag,
            "-O2",
            "-std=gnu11",
            "-static",
            "-Wall",
            "-Werror",
            "-UNDEBUG",
            "-I",
            str(HERE),
            "-I",
            str(work),
            "-x",
            "c",
            "-",
            "-o",
            str(binary),
        ]
        subprocess.run(args, input=RUNNER, text=True, check=True, timeout=240)
        with binary.open("rb") as stream:
            elf = ELFFile(stream)
            assert elf["e_machine"] == "EM_AARCH64" and elf.little_endian
            assert not list(elf.iter_segments("PT_INTERP"))

        requests, expected = bytearray(), bytearray()

        def init(first, second, tids):
            requests.extend(struct.pack("<6I", 0, first, second, tids, 0, 0))
            native.latency_pair(first, second, tids)

        def select(at, tid, *loads):
            requests.extend(struct.pack("<6I", 1, at, tid, *loads))
            band = native.latency_select(at, tid, *loads)
            assert 0 <= band <= 2
            expected.append(band)
            return band

        interactive.verify(init, select)
        standard = len(expected)
        assert standard == 2 * 6425
        sweep = interactive.sensitivity(init, select)
        assert len(expected) == standard + sweep["bursts_per_mode"] * 2
        extra = 0
        rng = random.Random(7581)
        for first, second in permutations(range(3), 2):
            for mask in (0, 0xF0, 0xF9):
                init(first, second, mask)
                at = 0xFFFFFC00
                for i in range(4096):
                    at = (at + rng.choice((0, 1, 2, 3, 8, 62, 63, 64, 249, 250, 251))) & 0xFFFFFFFF
                    loads = (rng.choice((0, 1, 7, 8, 31, 32, 33, 80, 144)) for _ in range(3))
                    assert select(at, i % 8, *loads) in (first, second)
                    extra += 1
        result = subprocess.run(
            [emulator, "-cpu", "cortex-a53", str(binary)],
            input=bytes(requests),
            capture_output=True,
            timeout=180,
            check=False,
        )
        if result.returncode:
            raise RuntimeError(
                f"QEMU selector failed with {result.returncode}: {result.stderr[:400]!r}"
            )
        if result.stdout != expected:
            i = next(
                (
                    j
                    for j, (a, b) in enumerate(zip(expected, result.stdout, strict=False))
                    if a != b
                ),
                min(len(expected), len(result.stdout)),
            )
            raise AssertionError(f"Selection or stream length mismatch at decision {i}")
        return {
            "profile_decisions": standard,
            "sensitivity_decisions": 2 * sweep["bursts_per_mode"],
            "wrap_and_boundary_decisions": extra,
            "matching_decisions": len(expected),
            "request_sha256": sha256(requests).hexdigest(),
            "selection_sha256": sha256(expected).hexdigest(),
            "selector_source_sha256": sha256((work / "mlo.inc").read_bytes()).hexdigest(),
            "cpu": "cortex-a53",
            "physical": False,
        }


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--mt76", type=Path, required=True)
    cli.add_argument("--compiler", default="aarch64-linux-gnu-gcc")
    cli.add_argument("--cflag", action="append", default=[])
    cli.add_argument("--emulator", default="qemu-aarch64")
    args = cli.parse_args()
    print(json.dumps(replay(args.mt76, args.compiler, args.cflag, args.emulator), indent=2))
