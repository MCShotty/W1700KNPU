#!/usr/bin/env python3
"""Rebuild and exercise the committed TX8 candidate in an isolated local directory."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
KERNEL_C = "drivers/net/ethernet/airoha/airoha_npu.c"
KERNEL_H = "include/linux/soc/airoha/airoha_offload.h"


def verify(file, pin):
    if hashlib.sha256(file.read_bytes()).hexdigest() != pin:
        raise ValueError(f"Digest mismatch for {file}")


def run(repo, revision="r5", carrier_git=None, mt76_git=None):
    commit = subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True
    ).strip()
    for tool in (
        "tar",
        "git",
        "make",
        "ar",
        "gcc",
        "clang",
        "ld.lld",
        "dumpimage",
        "fdtget",
        "unsquashfs",
        "dtc",
    ):
        if not shutil.which(tool):
            raise SystemExit(f"Missing {tool}. See the replay instructions.")
    paths = ["firmware", "tools", "tests", "research/checkpoints", "releases/Daybreak21-R1"]
    if revision == "r6":
        if not shutil.which("patch"):
            raise SystemExit("Install GNU patch for the radio replay.")
        carrier_git = (carrier_git or repo / ".build/audit-openwrt").resolve()
        mt76_git = (mt76_git or repo / ".build/audit-mt76").resolve()
        spec = json.loads(subprocess.check_output(
            ["git", "-C", repo, "show", commit + ":firmware/tx8-r6.json"]
        ))
        for directory, pin in ((carrier_git, spec["carrier"]), (mt76_git, spec["mt76"]),
                               (mt76_git, spec["baseline_mt76"])):
            if (
                not directory.is_dir()
                or subprocess.run(
                    ["git", "-C", directory, "cat-file", "-e", pin + "^{commit}"]
                ).returncode
            ):
                raise SystemExit(
                    f"Missing {pin} in {directory}. Supply --carrier-git and --mt76-git (see r6 report)."
                )
        paths.append("research/stock/WXK001-05.00.30.82.bin.parts")
        paths.append("research/stock/WXK001-05.00.30.82.bin.parts.json")
    repo = repo.resolve()
    if not (repo / "firmware/source-lock.json").is_file():
        raise SystemExit("Specify the W1700KNPU checkout.")
    tmp = repo / ".local"
    tmp.mkdir(exist_ok=True)
    job = Path(tempfile.mkdtemp(prefix="tx8-replay-", dir=tmp))
    print(f"Private results and intermediates in {job}", flush=True)
    os.environ["GIT_CEILING_DIRECTORIES"] = str(tmp)
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    os.environ["NPU_EMULATION_TIMEOUT_US"] = "120000000"
    libs = repo / ".local/npu-reset/python-lib"
    if libs.is_dir():
        sys.path.insert(0, str(libs))
        os.environ["PYTHONPATH"] = os.pathsep.join([str(libs), os.environ.get("PYTHONPATH", "")])
    with subprocess.Popen(
        ["git", "-C", repo, "archive", commit, *paths], stdout=subprocess.PIPE
    ) as git:
        subprocess.run(["tar", "-x", "-C", job], stdin=git.stdout, check=True)
        if git.wait() != 0:
            raise RuntimeError("Unable to export the pinned revision")
    os.chdir(job)
    bundle = job / "tests/npu/tx8"
    (job / "tmp").mkdir()
    os.environ["TMPDIR"] = str(job / "tmp")
    sys.path.insert(0, str(job / "tools"))
    from tx8_candidate import read_spec, select

    spec = read_spec(job, revision)
    import verify_merged_image as fit
    import npu_image as image

    def call(*args, cwd=job):
        log = job / "replay.log"
        print("Running", " ".join(map(str, args)), flush=True)
        with log.open("ab") as f:
            rc = subprocess.run(args, cwd=cwd, stdout=f, stderr=f)
        if rc.returncode:
            print(log.read_text(errors="replace")[-1800:], file=sys.stderr)
            raise SystemExit(f"Failed. See {log}")

    # Extract only the exact upstream inputs from the repository's public archive.
    (itb,) = Path("releases/Daybreak21-R1").glob("*.itb")
    verify(itb, "0788f405337ceb030d873463bbf278497dcd9b86e8f75a1a3f57fd318eda195f")
    vendor = Path(".local/npu-quiescence/firmware")
    vendor.mkdir(parents=True)
    _, _, parts = fit.extract_fit_components(itb, Path("tmp"))
    fit.board_identity(parts["fdt"])
    for kind, pin in [("rv32", image.CODE_SHA), ("data", image.DATA_SHA)]:
        name = f"en7581_MT7996_npu_{kind}.bin"
        data = fit.run(
            [
                "unsquashfs",
                "-processors",
                "1",
                *fit._unsquashfs_extra_flags(),
                "-cat",
                parts["rootfs"],
                "lib/firmware/airoha/" + name,
            ]
        )
        (vendor / name).write_bytes(data)
        verify(vendor / name, pin)

    if revision == "r6":
        # Build the comparison pair while the unmodified TX7 parent lock is
        # still selected. An r6 export cannot be asked to stage r5 binaries.
        call(
            sys.executable,
            "tools/build_npu_pair.py",
            "--revision",
            "r5",
            "--output",
            job / ".local/r5-control",
        )
    select(job, revision)
    dtb = Path(".local/npu-bootmem/candidate/an7581-w1700k-ubi.dtb")
    dtb.parent.mkdir(parents=True)
    call(
        "dtc",
        "-q",
        "-@",
        "-I",
        "dts",
        "-O",
        "dtb",
        "-o",
        dtb,
        bundle / "fixtures/bootstrap-fixture.dts",
    )
    verify(dtb, "dfe83e60933b9905712ebd1dc35f182cf943acbbd6f03902031be3856cf70344")

    k = job / ".build/kernel-subset"
    for src, target in [("provider-upstream.c", KERNEL_C), ("airoha_offload.h", KERNEL_H)]:
        (k / target).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path("tests/npu/fixtures/airoha-npu-6.18.52") / src, k / target)
    call("git", "apply", bundle / "fixtures/provider-base.patch", cwd=k)
    verify(k / KERNEL_C, "10504df36c816c6bde7d3538222fc2884a0e2f10890e775254a1f7dfc5cb4f36")
    verify(k / KERNEL_H, "f5da81e31395bde119bcb564503bd747e1c8c245c720b8cbf5de2f8e4182c5a4")
    patches = job / "firmware/overlay/openwrt/target/linux/airoha/patches-6.18"
    for patch in sorted(patches.glob("999*.patch")):
        if any(f"+++ b/{p}\n" in patch.read_text() for p in (KERNEL_C, KERNEL_H)):
            call("git", "apply", "--include=" + KERNEL_C, "--include=" + KERNEL_H, patch, cwd=k)
    verify(k / KERNEL_C, spec["driver_sha256"])
    verify(k / KERNEL_H, spec["header_sha256"])
    for name in ("npu-pair", "npu-repeat"):
        call(sys.executable, "tools/build_npu_pair.py", "--output", job / ".local" / name)
    call(
        sys.executable,
        "tests/npu/test_npu_image.py",
        "--pair",
        ".local/npu-pair",
        "--compare",
        ".local/npu-repeat",
        "--report",
        ".local/tx8-pair.json",
        "-v",
    )
    call(
        sys.executable,
        "tests/npu/test_checked_loader.py",
        "--source",
        k / KERNEL_C,
        "--pair",
        ".local/npu-pair",
        "--name",
        "tx8-loader",
    )

    call(
        sys.executable,
        bundle / "activation.py",
        "--pair",
        ".local/npu-pair",
        "--publication",
        ".local/npu-loader-publish-20261010/tx8-loader/nominal",
        "--driver",
        k / KERNEL_C,
        "--report",
        job / "activation.json",
    )
    call(
        sys.executable,
        bundle / "traffic.py",
        "--pair",
        ".local/npu-pair",
        "--report",
        job / "traffic.json",
    )
    if revision == "r6":
        call(
            sys.executable,
            bundle / "triband/check.py",
            "--pair",
            job / ".local/npu-pair",
            "--compare-pair",
            job / ".local/r5-control",
            "--carrier-git",
            carrier_git,
            "--mt76-git",
            mt76_git,
            "--report",
            job / "triband.json",
        )
    result = json.loads((job / "activation.json").read_text())
    print(
        json.dumps(
            dict(
                commit=commit,
                report=str(job / "activation.json"),
                ready=result["ready"],
                started=result["start"],
                physical=result["physical"],
            )
        )
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", choices=("r5", "r6"), default="r5")
    parser.add_argument(
        "--carrier-git", type=Path, help="Local Git checkout containing the pinned OpenWrt carrier"
    )
    parser.add_argument(
        "--mt76-git", type=Path, help="Local Git checkout containing the pinned mt76 commit"
    )
    args = parser.parse_args()
    run(ROOT, args.revision, args.carrier_git, args.mt76_git)
