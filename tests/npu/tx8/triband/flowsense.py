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


def offload_switch(tree, src):
    """Do not invoke the router's UCI, procd or firewall."""
    block = src[src.index("get_flow_offload() {") : src.index("get_pppoe_offload() {")]
    block = block.replace("/etc/init.d/firewall reload", "fallback")
    stubs = r"""
uci() {
    case "$1" in
        get) echo "$initial" ;;
        set) echo "$2" >> actions; test "$fault" != set ;;
        commit) echo commit >> actions; test "$fault" != commit ;;
        *) exit 15 ;;
    esac
}
jsonfilter() { cat; }
ubus() { echo event >> actions; test "$fault" != event && test "$fault" != reload; }
fallback() { echo reload >> actions; test "$fault" != reload; }
"""
    actions = tree / "actions"
    for initial, value, fault, expected in (
        (0, "", "", "invalid"),
        (0, "2", "", "invalid"),
        (1, "1", "", "unchanged"),
        (1, "0", "", "changed"),
        (0, "1", "", "changed"),
        (0, "1", "set", "unsaved"),
        (0, "1", "commit", "unsaved"),
        (0, "1", "event", "fallback"),
        (0, "1", "reload", "load_error"),
    ):
        actions.write_text("")
        response = subprocess.check_output(
            [
                "sh",
                "-c",
                stubs + block + '\ninitial=$1; fault=$3; set_flow_offload "$2"\n',
                "test",
                str(initial),
                value,
                fault,
            ],
            cwd=tree,
            text=True,
            timeout=10,
        )
        calls = actions.read_text().splitlines()
        assert ("error" in json.loads(response)) == (
            expected in ("invalid", "unsaved", "load_error")
        )
        if expected in ("invalid", "unchanged"):
            assert not calls
        elif expected == "unsaved":
            assert "event" not in calls and "reload" not in calls
        else:
            changes = [
                f"firewall.@defaults[0].{key}={value}"
                for key in ("flow_offloading", "flow_offloading_hw")
            ]
            assert calls == changes + ["commit", "event"] + (["reload"] if fault else [])


def dashboard(tree, src):
    """Reuse the active poll, including sparse MLO link IDs and wide byte counters."""
    ppe = tree / "ppe"
    mld = "02:11:22:33:44:55"
    station = "02:11:22:33:44:66"
    wired = "02:11:22:33:44:77"
    (tree / "channels").write_text("""phy#0
        Interface ap-mld0
            type AP
            MLD with links:
              - link ID 7  link addr 02:00:00:00:00:10
                channel 1 (2412 MHz), width: 20 MHz
              - link ID 2  link addr 02:00:00:00:00:11
                channel 36 (5180 MHz), width: 80 MHz
              - link ID 12 link addr 02:00:00:00:00:12
                channel 5 (5975 MHz), width: 320 MHz
        Interface phy0.2-ap0
            type AP
            channel 149 (5745 MHz)
        Interface another
            type managed
            channel 1 (2412 MHz)
""")
    (tree / "dhcp.leases").write_text(f"1 {station} 192.0.2.1 client1 01\n")
    (ppe / "accounting").write_text(
        "mlo_binds=18446744073709551614 mlo_rejected=17 band0=5 band1=11 band2=18446744073709551598\n"
    )
    (ppe / "entries").write_text(
        f"00001 BND IPv4 5T orig=192.0.2.1:2345 eth={wired}->{mld} mlo_band=2 place=2 "
        "path=wired-to-wifi kind=routed slot=43 lease=284 packets=2 bytes=1101 source=npu-cdm4\n"
        f"00002 BND IPv6 5T eth={station}->{mld} mlo_band=1\n"
        f"00003 BND IPv4 5T eth={station}->{wired} data=00000000\n"
        f"00004 UNB IPv4 5T orig=192.0.2.1:1133 eth={station}\n"
        f"00005 BND IPv4 5T eth={mld} mlo_band=7\n"
        "00006 FIN IPv4 5T orig=192.0.2.1:2266\n"
    )
    (ppe / "bind").write_text("99999\n")
    stubs = r"""
cat() {
    case "$1" in ./ppe/*) echo "$1" >> scans ;; esac
    command cat "$@"
}
iw() {
    if [ "$#" = 1 ]; then cat channels; return; fi
    case "$2" in
        ap-mld0) echo "Station 02:11:22:33:44:55 (on $2)" ;;
        phy0.2-ap0) echo "Station 02:11:22:33:44:66 (on $2)" ;;
        *) exit 1 ;;
    esac
    echo "  tx bytes: $TEST_BYTES"
}
ip() { echo "192.0.2.1 dev br-lan lladdr 02:11:22:33:44:66 REACHABLE"; }
bridge() { [ "$4" != lan2 ] || echo "02:11:22:33:44:77 master br-lan"; }
uci() { :; }
date() { echo "$TEST_NOW"; }
get_status() { printf '{"bnd":%s,"total":%s}' "$1" "$2"; }
get_npu_bypass() { printf '{"bnd":%s}' "$1"; }
"""
    read = src[src.index("ap_link_map() {") : src.index("get_token_info() {")]
    read += src[src.index("get_wifi_stats() {") : src.index("get_bridge_stats() {")]
    read = read.replace("/sys/kernel/debug/", "./").replace("/tmp/", "./")
    script = stubs + read + "\nget_ppe_entries 1\n"
    phy = tree / "ieee80211/phy0"
    mt = phy / "mt76"
    mt.mkdir(parents=True)
    (mt / "tx_stats").write_text("")
    link_root = phy / "netdev:ap-mld0/stations" / mld

    def poll(n):
        (tree / "scans").write_text("")
        (mt / "band_bytes").write_text(
            "".join(
                f"Phy band {b}\nrx_ampdu_bytes: {v}\n"
                for b, v in enumerate((1000 if n == 0 else 50, 0, 6000000000 + 3000000000 * n))
            )
        )
        for i, link in enumerate((7, 2, 12)):
            target = link_root / f"link-{link}"
            target.mkdir(parents=True, exist_ok=True)
            (target / "stats").write_text(f"tx_bytes: {5000000000 + (i + 1) * 1250000 * n}\n")
            (target / "rx_fragments").write_text(f"{(i + 1) * 100 * n}\n")
        raw = subprocess.check_output(
            [
                "sh",
                "-c",
                f"TEST_NOW={100 + n * 10}; TEST_BYTES={5000000000 + n * 1250000}\n" + script,
            ],
            cwd=tree,
            text=True,
            timeout=20,
        )
        assert (tree / "scans").read_text().splitlines() == ["./ppe/entries"]
        return json.loads(raw)

    poll(0)
    result = poll(1)
    assert result["status"] == {"bnd": 4, "total": 6} and result["bypass"]["bnd"] == 4
    bnd = result["bnd"]
    assert bnd["band_bnd"] == [0, 2, 1] and bnd["port_bnd"] == [0, 2, 0, 0]
    assert bnd["unassigned"] == 1 and bnd["mlo_active"] == [0, 1, 1]
    assert result["mlo_binds"]["bands"][2] == "18446744073709551598"
    assert result["unb"]["band_unb"] == [0, 1, 0]
    assert len(bnd["handoffs"]) == 1 and bnd["handoffs"][0]["packets"] == "2"
    clients = {c["mac"]: c for c in bnd["client_bnd"]}
    assert len(clients) == 2 and clients[mld]["bnd"] == 3 and clients[mld]["multi"] == 1
    assert clients[station]["host"] == "client1" and clients[station]["ip"] == "192.0.2.1"
    bands = sorted(result["wifi"]["bands"], key=lambda row: row["band"])
    assert [b["hw_tx_mbps"] for b in bands] == [1, 2, 3], bands
    assert [b["hw_rx_mbps"] for b in bands] == [0, 0, 2400], bands
    assert [b["tx_mbps"] for b in bands] == [0, 1, 0], bands
    assert [b["frames_ps"] for b in bands] == [10, 20, 30], bands
    return result


def verify(folder, carrier, spec):
    tree = folder / "flowsense"
    pin = spec["carrier"]
    source.export(carrier, pin, tree, PKG)
    patch = ROOT / "firmware/tx8" / tx8_candidate.FLOWSENSE
    assert sha256(patch.read_bytes()).hexdigest() == spec["flowsense_patch_sha256"]
    subprocess.run(["patch", "-p1", "-s", "--batch", "--fuzz=0", "-i", patch], cwd=tree, check=True)
    for name, digest in spec["flowsense_files"].items():
        assert sha256((tree / name).read_bytes()).hexdigest() == digest
    src = (tree / PKG / RPC).read_text()
    body = src[src.index("ap_link_map() {") : src.index("get_token_info() {")]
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
        rows.append(
            f"{i:05x}{prefix}place={i % 16} path={way} kind={kind} slot={i} lease={i + 1} {stats}\n"
        )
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
    offload_switch(tree, src)
    poll = dashboard(tree, src)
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
        text = subprocess.check_output(
            [
                node,
                "-e",
                fun
                + '\nconsole.log(buildPpeTerminalBody(JSON.parse(require("fs").readFileSync(0,"utf8"))));',
            ],
            input=json.dumps(poll),
            text=True,
            timeout=10,
        )
        assert "MLO EGRESS" in text and "18446744073709551598" in text and "17 rejected" in text
        loader = js[
            js.index("function loadDashboard()") : js.index(
                "return view.extend(", js.index("function loadDashboard()")
            )
        ]
        program = r"""
const assert = require("node:assert/strict");
const ppe = JSON.parse(require("node:fs").readFileSync(0,"utf8"));
let lookups = 0;
function callPpeEntries(full) { assert.equal(full,1); lookups++; return Promise.resolve(ppe); }
for (const name of ["TokenInfo","FrameEngine","GetVlanOffload","TxStats","GetDeviceMode",
    "GetWanHealth","GetJitterResult","GetConflictAlerts","GetBridgeStats","GetFlowOffload",
    "GetPppoeOffload","GetEthStats"]) global["call"+name] = () => null;
loadDashboard().then(d => {
    assert.equal(lookups, 1);
    assert.equal(d.length,16);
    assert.equal(d[0],ppe.status);
    assert.equal(d[1],ppe);
    assert.equal(d[7],ppe.bypass);
    assert.equal(d[11],ppe.wifi);
});
"""
        subprocess.run(
            [node, "--unhandled-rejections=strict", "-e", loader + program],
            input=json.dumps(poll),
            text=True,
            timeout=10,
            check=True,
        )
    return dict(
        offload_switch_cases=9,
        dashboard_table_reads=1,
        sparse_link_ids=[7, 2, 12],
        bound=516,
        detail_rows=25,
        leases=len(counts),
        exact_decimal=True,
        terminal_rendered=bool(node),
    )
