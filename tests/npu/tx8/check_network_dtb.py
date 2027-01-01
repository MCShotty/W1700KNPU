"""Test the r6 network wiring gate on a compiled W1700K device tree.

Only temporary copies of the input DTB are changed. The interface setup
function runs in a shell with a local capture stub, without invoking UCI.
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import verify_merged_image as image

ETH = "/soc/ethernet@1fb50000"
SWITCH = "/soc/switch@1fb58000"
PCIE = "/soc/pcie@1fc00000"
WIFI = PCIE + "/pcie@0,0/wifi@0,0"
PHYS = SWITCH + "/mdio"
NPU = "/soc/npu@1e900000"


def board_ports(tree):
    network = "target/linux/airoha/an7581/base-files/etc/board.d/02_network"
    pin = json.loads((ROOT / "firmware/tx8/r6-mainline.json").read_bytes())["openwrt"]
    proc = subprocess.run(
        ["git", "-C", tree, "show", pin + ":" + network], capture_output=True, check=True
    )
    assert (tree / network).read_bytes() == proc.stdout
    source = proc.stdout.decode()
    first = source.index("an7581_setup_interfaces()")
    body = source[first : source.index("\n}", first) + 2]
    script = (
        'ucidef_set_interfaces_lan_wan() { printf "%s\\n" "$1" "$2"; }\n'
        + body
        + "\nan7581_setup_interfaces gemtek,w1700k-ubi\n"
    )
    lan, wan = subprocess.check_output(
        ["/bin/sh", "-eu", "-c", script], env={"PATH": "/nonexistent"}, text=True, timeout=10
    ).splitlines()
    return lan.split(), wan


def check(dtb, tree):
    image.board_identity(dtb)
    ports = image.verify_r6_network(dtb)
    assert (ports["lan"], ports["wan"]) == board_ports(tree)
    phandle = image.prop(dtb, ETH, "phandle", "x")
    lan = image.prop(dtb, WIFI + "/band@0", "nvmem-cells", "x").split()[0]
    qdma = image.prop(dtb, ETH, "memory-region", "x").split()
    changes = {
        "wan_label": ("s", ETH + "/ethernet@2", "openwrt,netdev-name", "lan2"),
        "lan_mode": ("s", ETH + "/ethernet@4", "phy-mode", "internal"),
        "wan_phy": (
            "x",
            ETH + "/ethernet@2",
            "phy-handle",
            image.prop(dtb, PHYS + "/ethernet-phy@5", "phandle", "x"),
        ),
        "lan_pcs": (
            "x",
            ETH + "/ethernet@4",
            "pcs-handle",
            image.prop(dtb, "/soc/pcs@1fa08000", "phandle", "x"),
        ),
        "phy_disabled": ("s", PHYS + "/ethernet-phy@8", "status", "disabled"),
        "switch_label": ("s", SWITCH + "/ports/port@1", "label", "lan4"),
        "switch_disabled": ("s", SWITCH, "status", "disabled"),
        "cpu_port": ("x", SWITCH + "/ports/port@6", "ethernet", phandle),
        "cpu_link": ("i", ETH + "/ethernet@1/fixed-link", "speed", "1000"),
        "no_duplex": ("delete", SWITCH + "/ports/port@6/fixed-link", "full-duplex"),
        "qdma_order": ("x", ETH, "memory-region", *reversed(qdma)),
        "qdma_no_map": ("delete", "/reserved-memory/qdma0-buf@87000000", "no-map"),
        "bad_npu": ("x", ETH, "airoha,npu", phandle),
        "disabled_hif": ("s", "/soc/pcie@1fc40000", "status", "disabled"),
        "duplicate_lane": ("s", "/soc/pcie@1fc20000", "status", "okay"),
        "pcie_width": ("i", PCIE, "num-lanes", "1"),
        "pci_missing_ranges": ("delete", PCIE + "/pcie@0,0", "ranges"),
        "pci_wrong_ranges": ("x", PCIE + "/pcie@0,0", "ranges", "1"),
        "wifi_npu": ("x", WIFI, "airoha,npu", phandle),
        "wifi_ethernet": ("x", WIFI, "airoha,eth", image.prop(dtb, NPU, "phandle", "x")),
        "eeprom": ("x", WIFI, "nvmem-cells", lan),
        "band_mac_alias": ("x", WIFI + "/band@2", "nvmem-cells", lan, "1"),
        "band_disabled": ("s", WIFI + "/band@1", "status", "disabled"),
    }
    with tempfile.TemporaryDirectory() as work:
        temp = Path(work) / "test.dtb"
        for name, (kind, *values) in changes.items():
            shutil.copyfile(dtb, temp)
            flags = ["-d"] if kind == "delete" else ["-t", kind]
            subprocess.run(["fdtput", *flags, temp, *values], check=True)
            try:
                image.verify_r6_network(temp)
            except ValueError as error:
                assert "Unexpected W1700K network wiring" in str(error), name
            else:
                raise AssertionError(f"Modified device tree accepted for {name}")
        # An exported DTB can number phandles differently. Check relationships.
        shutil.copyfile(dtb, temp)
        for node, key in ((ETH, "phandle"), (WIFI, "airoha,eth")):
            subprocess.run(["fdtput", "-t", "x", temp, node, key, "55555"], check=True)
        assert image.verify_r6_network(temp) == ports

    return {
        "dtb_sha256": image.sha(dtb),
        "topology": ports,
        "renumbered_reference": True,
        "rejected_mutations": list(changes),
        "physical": False,
    }


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dtb", required=True, type=Path)
    parser.add_argument("--tree", required=True, type=Path, help="Prepared OpenWrt checkout")
    print(json.dumps(check(**vars(parser.parse_args())), indent=2))
