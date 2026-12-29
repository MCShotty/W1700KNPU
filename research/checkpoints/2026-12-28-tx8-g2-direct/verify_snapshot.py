"""Check direct G2, the legacy probe control, TC and snapshot redaction in the selected kernel."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tests/npu"))
from test_host_queue_publication import declaration, function


def verify(kernel, work, direct):
    driver = kernel / "drivers/net/ethernet/airoha"
    spec = json.loads((ROOT / "firmware/tx8-r6.json").read_bytes())
    for name, digest in spec["ppe_sources"].items():
        assert sha256((driver / name).read_bytes()).hexdigest() == digest, name
    s = (driver / "airoha_ppe.c").read_text()
    h = (driver / "airoha_eth.h").read_text()
    debug = (driver / "airoha_ppe_debugfs.c").read_text()
    start = debug.index("if (report.check)")
    fmt = debug[start : debug.index("\n	}", start)]
    cc = (ROOT / "tests/npu/tx8/triband/qdma.c").read_text()
    start = s.index("#define TX8_G0_MASK")
    end = s.index("struct airoha_ppe_dma_buf {", start)
    (work / "accounting.inc").write_text(
        declaration(h, "struct", "airoha_tx8_report")
        + "\n"
        + s[start:end]
        + function(s, "tx8_flow_delta")
        + """
struct seq_file {int index;};
#define seq_printf(m,...) printf(__VA_ARGS__)
#define seq_puts(m,l) printf("%s",l)
#define airoha_ppe_foe_entry_get_stats(...) false
"""
        + function(s, "airoha_tx8_snapshot")
        + "\n"
        + function(s, "airoha_tx8_counter_status")
        + "\nstatic void format_report(struct airoha_ppe *ppe, struct airoha_tx8_report report, struct airoha_foe_stats64 stats) {\n"
        + fmt
        + "\n}\n"
    )
    if direct:
        main = (HERE / "direct.c").read_text()
    else:
        # Adapt the earlier paired test to the v4 pool type and the
        # seven-bit software key. Keep all observed counts unchanged.
        main = (HERE.parent / "2026-12-28-tx8-g2/probe.c").read_text()
        main = main.replace(
            "struct tx8_g2_counter probes[TX8_G2_MAX]", "struct tx8_g2_bank probes[1]"
        )
        main = main.replace("(TX8_G2_KEY | i)", "(TX8_G2_KEY | (64 + i))")
    cc = cc[: cc.index("int main(void)")] + main
    cc = cc.replace("typedef uint64_t u64;", "typedef unsigned long long u64;")
    (work / "tool.c").write_text(cc)
    sp.run(
        [
            "gcc",
            "-std=gnu11",
            "-Wall",
            "-Werror",
            "-Wno-unused-function",
            "-O2",
            "-fsanitize=undefined,address",
            "-no-pie",
            "-I",
            ROOT / "tests/npu/tx8/triband",
            work / "tool.c",
            "-o",
            work / "test",
        ],
        check=True,
    )
    status = sp.check_output([work / "test"]).decode()
    (work / "ppe").mkdir()
    lines = status.splitlines(keepends=True)
    (work / "ppe/bind").write_text("".join(lines[:5]))
    (work / "ppe/accounting").write_text("".join(lines[5:]))
    output = sp.check_output(["sh", ROOT / "tools/tx8_counter_snapshot.sh", work]).decode()
    assert "orig=" not in output and "fixture" not in output and "redaction-test" not in output
    if direct:
        assert "g2_bank=lan state=ready reason=none tests=5 required=5" in output
        assert "used=126 capacity=126 reserved=0 retired=0" in output
        assert "g2_bank=wan state=failed reason=alias tests=0 required=5" in output
        for tag in (1, 65, 126):
            assert (
                f"id={tag} observed=direct packets={tag} bytes={100 * tag} source=qdma-g2" in output
            )
        assert (
            "g2_check=1 path=wired bank=wan family=0 id=1 packets=12 bytes=600 source=qdma"
            in output
        )
        assert "family=0 id=1 packets=3 bytes=512 source=qdma" in output
        assert "ppe_bound=5 qdma_measured=5 unavailable=0 g2_direct=3" in output
        return output.splitlines()
    assert "g2_limit=4 g2_first=1 g2_lan=4 g2_wan=0" in output
    assert "g2_ambiguous=1 policy_changes=0" in output
    assert "id=65 observed=low packets=1 bytes=100 source=qdma-g2-probe" in output
    assert "id=66 observed=high packets=2 bytes=200 source=qdma-g2-probe" in output
    assert "id=67 observed=ambiguous source=unavailable" in output
    assert "id=68 observed=pending source=unavailable" in output
    assert "family=0 id=1 packets=4 bytes=400 source=qdma" in output
    assert "ppe_bound=5 qdma_measured=1 unavailable=2 g2_probes=2" in output
    return output.splitlines()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    args = parser.parse_args()
    results = {}
    for mode in ("paired", "direct"):
        with tempfile.TemporaryDirectory() as tmp:
            results[mode] = verify(args.kernel, Path(tmp), mode == "direct")
    print(json.dumps(results, indent=2))
