"""Compare the selected OpenWrt configuration and hostapd output to the factory replay.

Pass the prepared OpenWrt source tree and patched hostapd source directory.
This extra check runs entirely offline and never starts a radio service.
"""

import argparse
import json
import re
import subprocess
import tempfile
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
WIFI = "package/network/config/wifi-scripts/files-ucode/usr/share/ucode/wifi/"
HOSTAP_PINS = {
    "src/ap/wmm.c": "d7eb6551bec8792cb302e220e192cdafda4b53c8d7304d33a6e43d6162a95836",
    "src/common/ieee802_11_defs.h": "5b6e6482109a10efcd3f344dd994fbaa93d7eae61f986e0bdd455876231d6f7a",
    "src/common/ieee802_11_common.h": "436737220b9a1b87b6188cd47ac6a5221d43399a644ce9d483a4221f9b5f51ee",
    "src/ap/ap_config.c": "ff762385275992da2fc7a7a4b736a9bfbd91cc7538f8c38c790c466446701db9",
    "src/common/ieee802_11_common.c": "7275cb600cf0665ee080ece2e751bc89f4c7196391b252c6a5616a0a40897948",
    "src/drivers/driver_nl80211.c": "590fbe4c623b5eb06bd6661f5ea990277b20c636ba97486035bffa531db60564",
    "src/drivers/driver.h": "9ade37648432fe5db17accd3890144dfb94d47853b8ba115e20d546bcad88445",
}

# Keep the earlier hostapd layout and the r6 per-BSS layout separate.
MAINLINE_HOSTAP = {
    "src/ap/wmm.c": "3cf39bb135350d3e68665a9c09b25d1deecff6f1b4be6c204cce69d988c93f46",
    "src/common/ieee802_11_defs.h": "e208f27bef2e57a97fe7f61c7f01b75033ded85566919ec4f42a6d8ecccf5090",
    "src/common/ieee802_11_common.h": "0bd9969ab20d5d826aca4727b6529080c69f49401e8016ed51f07e216a2c5797",
    "src/ap/ap_config.c": "2b3e34b67bf3dcaaac7d3dbdee51f573f8257715d04fd705ea9b0dc726e2656a",
    "src/common/ieee802_11_common.c": "100c496f9539cf082d7dce817ca410226725c03ad93c1ef06de767b7e379f6ad",
    "src/drivers/driver_nl80211.c": "69157824b4f3b29d499f71c26f181c187b33cb90d1011608699d428bd900fdb2",
    "src/drivers/driver.h": "210b444b6274f76ebfc7996f3a07333410846c18db4c9bf3a562a041b258a93a",
}
MAINLINE_WIFI = {
    WIFI + "common.uc": "8fd436fe9f3dde1cf6bed0e385d60d02361258a9b554d897453f5ab0bc66714e",
    WIFI + "ap.uc": "28cd35cf7e3b3ed753a7daf74e79fa64948bb67b0bbe7eb96f1f29ab30b66b35",
    WIFI + "hostapd.uc": "d0fce84726613df13a2182df9b89041e0b29210c06173ed08127e9f4b61a7bb2",
}


def extract(s, first, last):
    start = s.index(first)
    stop = s.index(last, start) + len(last)
    return s[start:stop]


def channel_program(root, mainline):
    pins = {
        r["path"]: r["sha256"]
        for r in json.loads((ROOT / "firmware/source-lock.json").read_bytes())["openwrt"][
            "changed_files"
        ]
    }

    if mainline:
        pins = MAINLINE_WIFI

    def script(name):
        file = WIFI + name + ".uc"
        data = (root / file).read_bytes()
        assert sha256(data).hexdigest() == pins[file]
        return data.decode()

    common = script("common")
    device = script("hostapd")
    ap = script("ap")
    assert "config.wmm_enabled = 1;" in ap and "'wmm_enabled'" in ap
    assert "wmm_ac_" not in ap + device
    code = """'use strict';
let config_data = '';
let phy_capabilities={ht_capa:0,vht_capa:0,he_phy_cap:[],he_mac_cap:[],eht_phy_cap:[]};
"""
    for name in ("set_default", "append_raw", "append", "append_vars"):
        code += extract(common, "function " + name + "(", "\n};") + "\n"
    code += extract(device, "function device_htmode_append(", "\n}") + "\n"
    return code


def generator(root, ucode, work, mainline):
    code = channel_program(root, mainline)
    code += """
for (let config in [
  {band:'2g',hw_mode:'g',htmode:'EHT20',channel:6},
  {band:'5g',hw_mode:'a',htmode:'EHT160',channel:36},
  {band:'6g',hw_mode:'a',htmode:'EHT320',channel:37},
  {band:'5g',hw_mode:'a',htmode:'EHT80',channel:36,tx_queue_data2_burst:0},
  {band:'5g',hw_mode:'a',htmode:'EHT80',channel:36,tx_queue_data2_burst:1.5}
]) {
  config_data = '';
  device_htmode_append(config);
  printf('%J\\n',config_data);
}
"""
    path = work / "radio.uc"
    path.write_text(code)
    text = subprocess.check_output([ucode, path], text=True)
    result = []
    for line in text.splitlines():
        cfg = json.loads(line)
        burst = re.findall(r"^tx_queue_data2_burst=([\d.]+)$", cfg, re.MULTILINE)
        assert len(burst) <= 1
        result.append(burst[0] if burst else None)
    assert [float(x or 0) for x in result] == [0, 2, 0, 0, 1.5]
    return result


def compile_hostap(src, work, mainline):
    pins = MAINLINE_HOSTAP if mainline else HOSTAP_PINS

    def read(name):
        data = (src / name).read_bytes()
        assert sha256(data).hexdigest() == pins[name], name
        return data.decode()

    wmm = read("src/ap/wmm.c")
    headers = read("src/common/ieee802_11_defs.h")
    common = read("src/common/ieee802_11_common.h")
    config = read("src/ap/ap_config.c")
    parser = read("src/common/ieee802_11_common.c")
    driver = read("src/drivers/driver_nl80211.c")
    assert "case 2:" in driver and "NL80211_TXQ_ATTR_QUEUE, NL80211_TXQ_Q_BE" in driver
    conversion = extract(driver, "(burst_time * 100", "/ 32")
    snippets = [
        extract(common, "struct hostapd_wmm_ac_params {", "\n};"),
        extract(common, "struct hostapd_tx_queue_params {", "\n};"),
        extract(read("src/drivers/driver.h"), "struct hostapd_wmm_rule {", "\n};"),
        extract(headers, "#define WMM_OUI_TYPE", "#define WMM_VERSION 1"),
        extract(headers, "#define WMM_AC_AIFSN_MASK", "} STRUCT_PACKED;"),
        extract(parser, "static int hostapd_config_read_int10(", "\n}"),
        extract(parser, "static int valid_cw(", "\n}"),
        extract(parser, "int hostapd_config_tx_queue(", "\n}"),
    ]
    if mainline:
        snippets.append(extract(headers, "#define WLAN_EID_EDCA_PARAM_SET ", "\n"))
    (work / "types.inc").write_text("\n".join(snippets))
    functions = extract(wmm, "static inline u8 wmm_aci_aifsn(", "return pos;\n}")
    definitions = extract(config, "#define ecw2cw(ecw)", "#undef ecw2cw").replace(
        "struct hostapd_bss_config *bss;", ""
    )
    if mainline:
        # AP queue defaults are per radio. The values announced to clients
        # and their change counters moved to individual BSS instances.
        bss = extract(config, "void hostapd_config_defaults_bss(", "\n}")
        ac = extract(bss, "const int aCWmin =", "1504 / 32, 0 };")
        advertised = extract(
            bss, "bss->wmm_ac_params[0] = ac_be;", "bss->wmm_ac_params[3] = ac_vo;"
        )
        assigns = extract(config, "conf->tx_queue[0] = txq_vo;", "conf->tx_queue[3] = txq_bk;")
        assigns += "\n{\n" + ac + "\n" + advertised + "\n}\n"
    else:
        assigns = extract(config, "conf->wmm_ac_params[0] = ac_be;", "conf->tx_queue[3] = txq_bk;")
    (work / "selected.inc").write_text(
        functions
        + "\nstatic void defaults(struct hostapd_bss_config *bss) {\n"
        + definitions
        + "\nconf = &settings;\n"
        + assigns
        + "\n}\nstatic int txop(int burst_time) { return "
        + conversion
        + "; }\n"
    )
    exe = work / "compare"
    subprocess.run(
        [
            "gcc",
            "-std=gnu11",
            *(["-DPER_BSS_WMM"] if mainline else []),
            "-O2",
            "-Wall",
            "-Werror",
            "-I",
            work,
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            "-no-pie",
            Path(__file__).with_suffix(".c"),
            "-o",
            exe,
        ],
        check=True,
    )
    return exe


def main(args):
    report = json.loads(args.replay.read_bytes())["wmm_factory"]
    marker = args.openwrt / WIFI / "hostapd.uc"
    mainline = sha256(marker.read_bytes()).hexdigest() == MAINLINE_WIFI[WIFI + "hostapd.uc"]
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        bursts = generator(args.openwrt, args.ucode, work, mainline)
        exe = compile_hostap(args.hostapd, work, mainline)
        result = {}
        for i, key in enumerate(("2g", "5g", "6g", "5g_zero", "5g_custom")):
            control = report["profiles"][key[:2]]
            raw = json.loads(subprocess.check_output([exe, bursts[i] or "-"]))
            assert raw["wmm_ac_hex"] == control["wmm_ac_hex"]
            for n, entry in enumerate(raw["ap"]):
                expected = [control["ap"][k][n] for k in ["Aifsn", "Cwmin", "Cwmax", "Txop"]]
                if n == 0:
                    expected[3] = [0, 63, 0, 0, 47][i]
                assert entry == expected, (key, n, entry, expected)
            result[key] = dict(burst=bursts[i], **raw)
    print(
        json.dumps(
            {
                "profiles": result,
                "sources": MAINLINE_HOSTAP if mainline else HOSTAP_PINS,
                "per_bss": mainline,
                "scope": (
                    "Selected ucode generator and compiled hostapd extracts. "
                    "Radio capabilities are modeled. No physical radio or firmware acknowledgment."
                ),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--hostapd", type=Path, required=True)
    p.add_argument("--openwrt", type=Path, required=True)
    p.add_argument("--ucode", default="ucode")
    p.add_argument("--replay", type=Path, required=True)
    main(p.parse_args())
