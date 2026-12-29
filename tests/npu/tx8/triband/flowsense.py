"""Run the selected FlowSense parser on synthetic debugfs. No RPC or router calls."""

import json
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess

import source
import tx8_candidate

ROOT = Path(__file__).resolve().parents[4]
PKG = "package/luci-app-airoha-flowsense"
RPC = "root/usr/libexec/rpcd/luci.airoha_flowsense"
JS = "htdocs/luci-static/resources/view/airoha_flowsense/status.js"


def verify(folder, carrier, spec):
    tree = folder / "flowsense"
    pin = json.loads((ROOT / "firmware/source-lock.json").read_bytes())["openwrt"]["base"]
    source.export(carrier, pin, tree, PKG)
    patch = ROOT / "firmware/tx8" / tx8_candidate.FLOWSENSE
    assert sha256(patch.read_bytes()).hexdigest() == spec["flowsense_patch_sha256"]
    subprocess.run(
        ["patch", "-p1", "-s", "--batch", "--fuzz=0", "-i", patch], cwd=tree, check=True
    )
    for name, digest in spec["flowsense_files"].items():
        assert sha256((tree / name).read_bytes()).hexdigest() == digest
    src = (tree / PKG / RPC).read_text()
    body = src[src.index("get_ppe_entries() {") : src.index("get_token_info() {")]
    body = body.replace("/sys/kernel/debug/", "./").replace("/tmp/dhcp.leases", "./empty")
    script = "iw() { :; }\nip() { :; }\nbridge() { :; }\n" + body + "\nget_ppe_entries\n"
    ppe = tree / "ppe"
    ppe.mkdir()
    (ppe / "entries").write_text("00327 UNB IPv4 5T orig=192.0.2.1:12\n")

    def read(data):
        (ppe / "bind").write_text(data)
        return json.loads(subprocess.check_output(["sh", "-c", script], cwd=tree))

    assert read("946")["bnd"]["total"] == 946
    assert read("")["bnd"]["total"] == 0
    prefix = " BND IPv4 5T orig=192.0.2.10:10 eth=00:00:00:00:00:01 "
    rows = []
    for i in range(512):
        way = "wifi-to-wifi" if i & 1 else "wired-to-wifi"
        size = 18446744073709551614 if i == 0 else 700
        kind = "bridge" if i % 3 == 0 else "routed"
        stats = (
            f"packets=2 bytes={size} source=npu-cdm4"
            if i != 1
            else "packets=n/a bytes=n/a source=unavailable"
        )
        rows.append(f"{i:05x}{prefix}place={i % 16} path={way} kind={kind} slot={i} lease={i + 1} {stats}\n")
    rows.insert(
        1,
        f"00100{prefix}path=wifi-to-wifi kind=bridge slot=512 lease=9 packets=1 bytes=2 source=npu-cdm4\n",
    )
    rows.insert(
        2,
        f"00101{prefix}path=wifi-to-wifi kind=bridge slot=21 lease=9 packets=1 bytes=2 source=qdma-probe\n",
    )
    rows.insert(
        3,
        f"00102{prefix}path=wifi-to-wifi kind=bridge slot=21 lease=9 packets=1 bytes=other source=npu-cdm4\n",
    )
    rows.insert(
        4,
        f"00103{prefix}path=wifi-to-wifi kind=bridge slot=0 lease=999 packets=1 bytes=2 source=npu-cdm4\n",
    )
    sample = read("".join(rows))
    bnd = sample["bnd"]
    counts = bnd["handoffs"]
    assert bnd["total"] == 516 and len(bnd["entries"]) == 25 and sample["unb"]["total"] == 1
    assert len(counts) == 512 and counts[-1]["lease"] == "512" and "bytes" not in counts[1]
    assert counts[0]["bytes"] == "18446744073709551614"
    node = shutil.which("node")
    if node:
        js = (tree / PKG / JS).read_text()
        fun = js[
            js.index("function buildPpeTerminalBody(") : js.index("function renderPpeTerminal(")
        ]
        output = subprocess.check_output(
            [
                node,
                "-e",
                fun
                + '\nconsole.log(buildPpeTerminalBody(JSON.parse(require("fs").readFileSync(0,"utf8"))));',
            ],
            input=json.dumps(sample),
            text=True,
        )
        assert "256/256 flows" in output and "255/256 flows" in output
        assert f"{18446744073709551614 + 255 * 700} bytes" in output and "178500 bytes" in output
        assert "Wi-Fi → Wi-Fi (routed)   unavailable" in output
        assert "Wired → Wi-Fi (bridge)   2 packets" in output
    return dict(
        bound=516,
        detail_rows=25,
        leases=len(counts),
        exact_decimal=True,
        terminal_rendered=bool(node),
    )
