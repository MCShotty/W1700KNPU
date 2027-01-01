"""Exercise the pinned firewall4 templates under its offline ubus/fs/nft mocks.

Pass the patched, unpacked firewall4 source directory. No live nft command,
configuration or network device is accessed.
"""

import argparse
import json
import os
import re
import subprocess
import tempfile
from hashlib import sha256
from pathlib import Path


def shell_retries(source):
    """Observe the real fw4 retry sequence under the upstream shell stubs."""
    with tempfile.TemporaryDirectory() as path:
        scenario = Path(path) / "retry"
        scenario.write_text(
            r"""
stub utpl '
case "$ACTION" in
    start)
        echo "{\"flow_offloading_bridge\": true}" >"$T/run/fw4.state"
        if [ "$NO_BRIDGE" = 1 ]; then echo routed
        elif [ "$NO_DEVICES" = 1 ]; then echo empty
        else echo both
        fi ;;
    refresh) echo restore ;;
esac'
table active
nft_answers 1 0
fw4 start || exit 2
calls
echo ---reload---
nft_answers 1 1 0 0
fw4 reload || exit 3
calls
echo ---failure---
nft_answers 1 1 1
fw4 reload && exit 4
calls
"""
        )
        result = subprocess.run(
            ["bash", "tests/lib/fw4-shell", str(scenario)],
            cwd=source,
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
    start, reload, failure = re.split(r"---(?:reload|failure)---", result.stdout)
    assert re.findall(r"nft loads <(.*?)>", start) == ["both", "routed"], start
    assert "bridge flow offloading disabled" in start
    assert re.findall(r"nft loads <(.*?)>", reload) == ["both", "routed", "empty", "restore"]
    assert re.findall(r"nft loads <(.*?)>", failure) == ["both", "routed", "empty"]
    assert "The ruleset failed to load." in failure
    assert "nft delete table" not in result.stdout
    return {"routed_retry": True, "empty_retry": True, "retain_rules": True}


def check(source, ucode, *, rendered=None, wan_vlan=False, wan_pppoe=False):
    source = source.resolve()
    spec = json.loads((Path(__file__).resolve().parents[4] / "firmware/tx8-r6.json").read_bytes())
    for name, pin in spec["firewall_files"].items():
        assert sha256((source / name).read_bytes()).hexdigest() == pin, name
    before = (source / "tests/07_refresh/20_flowtable_wireless_name").read_text()
    files = dict(
        re.findall(r"^-- File (.+?) --\n(.*?)^-- End --", before, re.DOTALL | re.MULTILINE)
    )
    assert "uci/firewall.json" in files and "ubus/network.interface~dump.json" in files
    if wan_vlan or wan_pppoe:
        # Routing and masquerade follow the L3 interface. The physical
        # ingress hook must survive PPPoE and VLAN stacking.
        key = "ubus/network.interface~dump.json"
        dump = json.loads(files[key])
        (interface,) = (i for i in dump["interface"] if i["interface"] == "wan")
        if wan_vlan:
            interface.update(device="eth1.201", l3_device="eth1.201")
        if wan_pppoe:
            interface.update(proto="pppoe", l3_device="pppoe-wan", data={})
            files["fs/opendir~_sys_class_net_pppoe_wan.json"] = "[]"
            files["fs/open~_sys_class_net_pppoe_wan_uevent.txt"] = "INTERFACE=pppoe-wan\n"
        files[key] = json.dumps(dump)
    if wan_vlan:
        files["fs/opendir~_sys_class_net_eth1_201.json"] = '["lower_eth1"]'
        files["fs/open~_sys_class_net_eth1_201_uevent.txt"] = "DEVTYPE=vlan\n"
    config = json.loads(files["uci/firewall.json"])
    result = {}
    for case in (
        "start",
        "late",
        "leave",
        "replace",
        "unchanged",
        "off",
        "no_hw",
        "no_bridge",
        "restricted",
        "unrelated",
        "removed_option",
        "bridge_probe_failed",
        "route_only_retry",
        "empty_lists",
        "bridge_flag_change",
        "route_flag_change",
        "include_table",
    ):
        with tempfile.TemporaryDirectory() as path:
            temp = Path(path)

            def put(name, value, temp=temp):
                target = temp / name
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_text(value if isinstance(value, str) else json.dumps(value))

            for name, data in files.items():
                if not name.startswith("after/"):
                    put(name, data)
            opts = config["defaults"][0]
            opts["flow_offloading"] = "0" if case == "off" else "1"
            opts["flow_offloading_hw"] = "0" if case == "no_hw" else "1"
            opts["flow_offloading_bridge"] = "0" if case == "no_bridge" else "1"
            if case == "removed_option":
                del opts["flow_offloading_bridge"]
            config["zone"][0]["forward"] = "DROP" if case == "restricted" else "ACCEPT"
            config["zone"][0]["name"] = "guest" if case == "unrelated" else "lan"
            # When the frames will run in the guest, permit forwarding
            # from the test LAN to its virtual WAN. The leave transaction
            # follows a replacement, which changed mld0 to mld1.
            guest = rendered is not None and case in (
                "start",
                "late",
                "leave",
                "replace",
                "route_only_retry",
            )
            wan = {"forwarding": [{"src": "lan", "dest": "wan"}]} if guest else {}
            put("uci/firewall.json", config | wan)

            def wireless(names):
                entries = [
                    {"ifname": name, "config": {"mode": "ap", "network": [network]}}
                    for name, network in [(n, "lan") for n in names] + [("guest0", "guest")]
                ]
                return {"radio1": {"up": True, "interfaces": entries}}

            extra = "mld1" if guest and case == "leave" else "mld0"
            initial = ["wlan0"] + ([extra] if case in ("leave", "replace") else [])
            current = ["wlan0"] + (
                ["mld0"] if case == "late" else ["mld1"] if case == "replace" else []
            )
            put("ubus/network.wireless~status.json", wireless(initial))
            put("after/ubus/network.wireless~status.json", wireless(current))
            for family, name in (("inet", "ft"), ("bridge", "fb")):
                key = f"fs/popen~_usr_sbin_nft_--terse_--json_list_flowtables_{family}.txt"
                tables = [{"flowtable": {"table": "fw4", "name": name}}]
                if case == "include_table" and family == "inet":
                    tables.append({"flowtable": {"table": "fw4", "name": "custom"}})
                put(key, {"nftables": tables})
                devices = ["eth0"]
                if family == "inet":
                    devices.append("eth1")
                    if wan_pppoe:
                        devices.append("pppoe-wan")
                for dev in initial:
                    devices.extend([dev, dev + ".sta*"])
                names = ", ".join(f'"{d}"' for d in sorted(devices))
                change = "route_flag_change" if family == "inet" else "bridge_flag_change"
                flags = "" if case == change else "\t\tflags offload\n"
                put(
                    f"fs/popen~_usr_sbin_nft_list_flowtable_{family}_fw4_{name}_2_dev_null.txt",
                    f"table {family} fw4 {{\n\tflowtable {name} {{\n\t\tdevices = {{ {names} }}\n"
                    + flags
                    + "\t\tcounter\n\t}\n}\n",
                )

            main = "./root/usr/share/firewall4/main.uc"
            action = (
                "refresh"
                if case in ("late", "leave", "unchanged")
                else "update"
                if case in ("replace", "bridge_flag_change", "route_flag_change", "include_table")
                else "print"
            )
            program = """{{%
                let main = {};
                let action = {};
                if (action != 'print') {{
                    render(() => include(main, {{ getenv: (name) => name == 'ACTION' ? 'start' : null }}));
                    unshift(MOCK_SEARCH_PATH, MOCK_SEARCH_PATH[0] + '/after');
                }}
                if ({})
                    global.system = (cmd) => index(cmd, 'add table bridge') >= 0 ? 1 : 0;
                include(main, {{
                    getenv: (key) => ({{ACTION: action, FW4_BRIDGE: '1', NO_DEVICES: {}, NO_BRIDGE: {},
                                       CHANGED: action == 'update' ? '1' : '0'}})[key],
                    exit: (code) => print(`exit ${{code}}\\n`)
                }});
            %}}""".format(
                json.dumps(main),
                json.dumps(action),
                json.dumps(case == "bridge_probe_failed"),
                json.dumps(case == "empty_lists"),
                json.dumps(case == "route_only_retry"),
            )
            run = subprocess.run(
                [
                    ucode,
                    "-S",
                    "-T,",
                    "-L./tests/lib",
                    "-L./root/usr/share/ucode",
                    "-D",
                    "MOCK_SEARCH_PATH=" + json.dumps([path, "./tests/mocks"]),
                    "-l",
                    "mocklib",
                    "-l",
                    "fw4",
                    "-",
                ],
                cwd=source,
                check=False,
                input=program,
                text=True,
                capture_output=True,
                timeout=15,
                env=dict(
                    os.environ, FW4_BRIDGE="1", NO_BRIDGE="1" if case == "route_only_retry" else ""
                ),
            )
            assert run.returncode == 0 and not run.stderr, (case, run.stderr)
            text = run.stdout
            if guest:
                rendered[case] = text
            assert "guest0" not in text
            if case == "empty_lists":
                assert "\n\t\tdevices = {" not in text
                assert "flowtable ft {" in text and "flowtable fb {" in text
                assert text.count("flags offload;") == 2
            elif case in ("bridge_flag_change", "route_flag_change", "include_table"):
                assert "exit 2" in text and "delete flowtable inet fw4 custom" not in text
                assert ("delete flowtable bridge fw4 fb\n" in text) == (
                    case == "bridge_flag_change"
                )
                assert ("delete flowtable inet fw4 ft\n" in text) == (case == "route_flag_change")
                assert text.count("flags offload;") == 2
            elif case in ("start", "replace"):
                lan = text.split("table bridge fw4 {", 1)[1]
                assert 'meta ibrname "br-lan" meta obrname "br-lan"' in lan
                assert "flags offload;" in lan and '"eth1"' not in lan and '"eth0"' in lan
                assert '"wlan0.sta*"' in lan and "flow offload @fb" in lan
                if case == "replace":
                    assert '"mld1"' in lan and "exit 2" in lan
                    for table in ("inet fw4 ft", "bridge fw4 fb"):
                        assert f"delete flowtable {table}\n" not in text
                        assert (
                            f'delete flowtable {table} {{\n\tdevices = {{ "mld0", "mld0.sta*" }};'
                            in text
                        )
            elif case == "unchanged":
                assert text.strip() == "exit 0", text
            elif case in ("late", "leave"):
                cmd = "add" if case == "late" else "delete"
                assert text.count(cmd + " flowtable") == 2 and text.strip().endswith("exit 0"), text
                for table in ("inet fw4 ft", "bridge fw4 fb"):
                    assert (
                        f'{cmd} flowtable {table} {{\n\tdevices = {{ "{extra}", "{extra}.sta*" }};'
                        in text
                    )
                assert text.count("flags offload;") == (2 if case == "late" else 0)
            else:
                assert "flowtable fb {" not in text and "delete table bridge fw4" in text, (
                    case,
                    text[-680:],
                )
                assert ("flowtable ft {" in text) == (case != "off")
                assert ("flags offload;" in text) == (case not in ("off", "no_hw"))
            result[case] = True
    return {**result, **shell_retries(source)}


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--source", required=True, type=Path)
    cli.add_argument("--ucode", default="ucode")
    print(json.dumps(check(**vars(cli.parse_args())), indent=2))
