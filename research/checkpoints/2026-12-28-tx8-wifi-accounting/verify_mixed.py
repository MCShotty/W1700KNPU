"""Validate TC and snapshot accounting together against the patched kernel tree."""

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


def verify(kernel, work):
    driver = kernel / "drivers/net/ethernet/airoha"
    spec = json.loads((ROOT / "firmware/tx8-r6.json").read_bytes())
    for name, digest in spec["ppe_sources"].items():
        assert sha256((driver / name).read_bytes()).hexdigest() == digest, name
    s = (driver / "airoha_ppe.c").read_text()
    h = (driver / "airoha_eth.h").read_text()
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
    )
    cc = cc[: cc.index("int main(void)")] + (HERE / "mixed.c").read_text()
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
            work / "tool.c",
            "-o",
            work / "test",
        ],
        check=True,
    )
    status = sp.check_output([work / "test"]).decode()
    (work / "ppe").mkdir()
    (work / "ppe/accounting").write_text(status)
    output = sp.check_output(["sh", ROOT / "tools/tx8_counter_snapshot.sh", work]).decode()
    print(output, end="")
    assert (
        "active=181 retired=0 full=2" in output
        and "lan_slots=91 wan_slots=91" in output
        and "wifi_in=180 paired=1 probe_limit=1 probe_full=1" in output
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.kernel, Path(tmp))
