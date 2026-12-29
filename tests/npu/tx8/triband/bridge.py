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


def check(source, ucode):
    source = source.resolve()
    spec = json.loads((Path(__file__).resolve().parents[4] / "firmware/tx8-r6.json").read_bytes())
    for name, pin in spec["firewall_files"].items():
        assert sha256((source / name).read_bytes()).hexdigest() == pin, name
    before = (source / "tests/07_refresh/20_flowtable_wireless_name").read_text()
    files = dict(
        re.findall(r"^-- File (.+?) --\n(.*?)^-- End --", before, re.DOTALL | re.MULTILINE)
    )
    assert "uci/firewall.json" in files and "ubus/network.interface~dump.json" in files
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
    ):
        with tempfile.TemporaryDirectory() as path:
            temp = Path(path)

            def put(name, value):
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
            put("uci/firewall.json", config)

            def wireless(names):
                entries = [
                    {"ifname": name, "config": {"mode": "ap", "network": [network]}}
                    for name, network in [(n, "lan") for n in names] + [("guest0", "guest")]
                ]
                return {"radio1": {"up": True, "interfaces": entries}}

            initial = ["wlan0"] + (["mld0"] if case in ("leave", "replace") else [])
            current = ["wlan0"] + (
                ["mld0"] if case == "late" else ["mld1"] if case == "replace" else []
            )
            put("ubus/network.wireless~status.json", wireless(initial))
            put("after/ubus/network.wireless~status.json", wireless(current))
            for family, name in (("inet", "ft"), ("bridge", "fb")):
                key = f"fs/popen~_usr_sbin_nft_--terse_--json_list_flowtables_{family}.txt"
                put(key, {"nftables": [{"flowtable": {"table": "fw4", "name": name}}]})
                devices = ["eth0"] + (["eth1"] if family == "inet" else [])
                for dev in initial:
                    devices.extend([dev, dev + ".sta*"])
                names = ", ".join(f'"{d}"' for d in sorted(devices))
                put(
                    f"fs/popen~_usr_sbin_nft_list_flowtable_{family}_fw4_{name}_2_dev_null.txt",
                    f"table {family} fw4 {{\n\tflowtable {name} {{\n\t\tdevices = {{ {names} }}\n"
                    "\t\tflags offload\n\t\tcounter\n\t}\n}\n",
                )

            main = "./root/usr/share/firewall4/main.uc"
            action = (
                "refresh"
                if case in ("late", "leave", "unchanged")
                else "update"
                if case == "replace"
                else "print"
            )
            program = """{%%
                let main = %s;
                let action = %s;
                if (action != 'print') {
                    render(() => include(main, { getenv: (name) => name == 'ACTION' ? 'start' : null }));
                    unshift(MOCK_SEARCH_PATH, MOCK_SEARCH_PATH[0] + '/after');
                }
                if (%s)
                    global.system = (cmd) => index(cmd, 'add table bridge') >= 0 ? 1 : 0;
                include(main, {
                    getenv: (key) => ({ACTION: action, FW4_BRIDGE: '1', CHANGED: action == 'update' ? '1' : '0'})[key],
                    exit: (code) => print(`exit ${code}\\n`)
                });
            %%}""" % (
                json.dumps(main),
                json.dumps(action),
                json.dumps(case == "bridge_probe_failed"),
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
                input=program,
                text=True,
                capture_output=True,
                timeout=15,
                env=dict(os.environ, FW4_BRIDGE="1"),
            )
            assert run.returncode == 0 and not run.stderr, (case, run.stderr)
            text = run.stdout
            assert "guest0" not in text
            if case in ("start", "replace"):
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
                        f'{cmd} flowtable {table} {{\n\tdevices = {{ "mld0", "mld0.sta*" }};'
                        in text
                    )
                assert text.count("flags offload;") == (2 if case == "late" else 0)
            else:
                assert "flowtable fb {" not in text and "delete table bridge fw4" in text, case
                assert ("flowtable ft {" in text) == (case != "off")
                assert ("flags offload;" in text) == (case not in ("off", "no_hw"))
            result[case] = True
    return result


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--source", required=True, type=Path)
    cli.add_argument("--ucode", default="ucode")
    print(json.dumps(check(**vars(cli.parse_args())), indent=2))
