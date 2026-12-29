"""Repeat the r4 comparison against a trusted replay directory for 3dfce5d."""

from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import tempfile


def check(path, expected):
    if sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError(f"Unexpected r4 input {path}")


def main(job):
    here = Path(__file__).resolve()
    runner = job / "tests/npu/tx8"
    driver = job / ".build/kernel-subset/drivers/net/ethernet/airoha/airoha_npu.c"
    pair = job / ".local/npu-pair"
    loader = job / ".local/npu-loader-publish-20261010/tx8-loader"
    check(runner / "activation.py", "436cbf906e22ec458a4735166805191ae7f0143a8ceba717ecf6e9cf1f06f696")
    check(driver, "e3b8356f852e232a3384d043a0ddca41c66631431a15a0770beff0561a6d5211")
    check(pair / "CODE.bin", "febf10f11c2f49eab2e86f79037cc124e3349764e960bd37e39b7f0397aef34c")
    check(pair / "DATA.bin", "7b42e8d1b73b3ade3447df31174b5571df293427140a645d12c9226100c7a493")
    receipt = json.loads((loader / "result.json").read_bytes())
    assert receipt["passed"]
    for name, digest in receipt["publication_output"].items():
        check(loader / "nominal" / name, digest)

    sys.path.insert(0, str(here.parents[3] / "tests/npu/tx8"))
    from meter import Meter

    os.chdir(job)
    sys.path.insert(0, str(runner))
    import activation as r4

    with tempfile.TemporaryDirectory(dir=job / ".local") as tmp:
        work = Path(tmp)
        h, files = r4.boot(pair, loader / "nominal", driver, work, {})
        live = r4.Live(h, work)
        meter = Meter(live.c, work)
        original = live.msg
        counts = {}

        def observe(*args, **kwargs):
            seq = live.seq()
            before = meter.read()
            result = original(*args, **kwargs)
            if seq in (320, 324, 327):
                counts[seq] = meter.read() - before
                print(seq, counts[seq], flush=True)
            return result

        # r4 enables a host scan helper at 328. Compare only earlier commands.
        live.msg = observe
        try:
            live.setup(files, {})
        finally:
            meter.close()
        print(json.dumps(counts, sort_keys=True))


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 2:
        raise SystemExit("Run python3 measure_r4.py <trusted r4 replay directory>")
    main(Path(sys.argv[1]).resolve())
