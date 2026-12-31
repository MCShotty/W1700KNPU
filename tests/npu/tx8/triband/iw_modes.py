"""Run the pinned fallback width code without starting wireless services.

The ucode calls an argument recorder. A host build of iw's actual channel
parser then checks its arguments. No socket is opened and no frequency is set.
The cases test channel geometry, independent of local regulatory permission.
"""

import argparse
import json
import shlex
import subprocess
import tempfile
from hashlib import sha256
from pathlib import Path

from compare_wmm import channel_program

ROOT = Path(__file__).resolve().parents[4]
SCRIPTS = "package/network/config/wifi-scripts/"
MAC = SCRIPTS + "files-ucode/lib/netifd/wireless/mac80211.sh"
WDEV = SCRIPTS + "files/usr/share/hostap/wdev.uc"

PARSER = r"""
#include <stdio.h>
#include "iw.h"
int main(int argc, char **argv)
{
    struct chandef ch;
    int n = 0, mhz;
    if (parse_freqchan(&ch, false, argc - 1, argv + 1, &n, false) || n != argc - 1)
        return 2;
    switch (ch.width) {
    case NL80211_CHAN_WIDTH_20_NOHT: mhz = 0; break;
    case NL80211_CHAN_WIDTH_20: mhz = 20; break;
    case NL80211_CHAN_WIDTH_40: mhz = 40; break;
    case NL80211_CHAN_WIDTH_80: mhz = 80; break;
    case NL80211_CHAN_WIDTH_160: mhz = 160; break;
    case NL80211_CHAN_WIDTH_320: mhz = 320; break;
    default: return 3;
    }
    printf("%u %d %u\n", ch.control_freq, mhz, ch.center_freq1);
}
"""


def cases():
    for family in ("HT", "VHT", "HE", "EHT"):
        for suffix, channel, freq in (("+", 1, 2412), ("-", 11, 2462)):
            yield (
                "2g",
                channel,
                family + "40" + suffix,
                freq,
                40,
                freq + (10 if suffix == "+" else -10),
            )
            yield "2g", channel, family + "40", freq, 40, freq + (10 if suffix == "+" else -10)
    for name in ("NONE", "NOHT", None):
        yield "2g", 1, name, 2412, 0, 2412
    for band, base, runs in (
        ("5g", 5000, [(36, 64), (100, 144), (149, 177)]),
        ("6g", 5950, [(1, 233)]),
    ):
        for first, last in runs:
            for width in (20, 40, 80, 160):
                slots = width // 20
                for start in range(first, last + 1, 4 * slots):
                    block = [start + i * 4 for i in range(slots)]
                    if block[-1] > last:
                        continue
                    center = base + (block[0] + block[-1]) * 5 // 2
                    for primary in block:
                        for name in ("HE", "EHT") if band == "6g" else ("VHT", "HE", "EHT"):
                            yield (
                                band,
                                primary,
                                name + str(width),
                                base + 5 * primary,
                                width,
                                center,
                            )
    # Use the explicit AP center list, including primary channels that
    # also fall within another legal 320 MHz block.
    for low, high, center in ((1, 61, 31), (65, 125, 95), (129, 189, 159), (193, 221, 191)):
        for primary in range(low, high + 1, 4):
            yield "6g", primary, "EHT320", 5950 + primary * 5, 320, 5950 + center * 5


def arguments(tree, ucode, requests):
    manifest = json.loads((ROOT / "firmware/tx8/r6-mainline.json").read_bytes())
    files = {row["path"]: row["sha256"] for row in manifest["openwrt_files"]}
    for name in (MAC, WDEV):
        assert sha256((tree / name).read_bytes()).hexdigest() == files[name]
    source = (tree / MAC).read_text()
    decoder = source[source.index("function iw_wide_mode(") : source.index("function config_add(")]
    dev = (tree / WDEV).read_text()
    start = dev[dev.index("let htmode = wdev.htmode") : dev.index("function iface_cb(")]
    assert start.count("system(") == 3
    program = (
        decoder
        + """
let calls;
function capture(argv) { push(calls, argv); }
function wdev_set_mesh_params() {}
function run(wdev) {
    let ifname = "fixture";
"""
        + start.replace("system(", "capture(")
        + """
let results = [];
for (let req in """
        + json.dumps(requests)
        + """) {
    let htmode = iw_htmode({band:req[0], channel:req[1], htmode:req[2]});
    calls = [];
    if (htmode != null)
        for (let mode in [ "mesh", "adhoc" ])
            run({mode, htmode, ssid:"test", freq:req[3]});
    push(results, htmode == null ? null : calls);
}
print(sprintf("%J", results));
"""
    )
    return json.loads(subprocess.check_output([ucode, "-"], input=program, text=True))


def check_ap(tree, ucode, normal):
    """Check fixed, multi-channel 5/6 GHz blocks against the AP generator."""
    rows = [row for row in normal if row[0] != "2g" and row[4] > 20]
    code = (
        channel_program(tree, mainline=True)
        + """
for (let row in """
        + json.dumps(rows)
        + """) {
    let config = { band:row[0], hw_mode:"a", htmode:row[2], channel:row[1] };
    config_data = "";
    device_htmode_append(config);
    print(sprintf("%J\\n", [config.eht_oper_centr_freq_seg0_idx,
        config.he_oper_centr_freq_seg0_idx, config.op_class]));
}
"""
    )
    output = subprocess.check_output([ucode, "-"], input=code, text=True)
    for row, raw in zip(rows, output.splitlines(), strict=True):
        band, channel, _, _, width, center = row
        primary, half, op_class = json.loads(raw)
        assert (5950 if band == "6g" else 5000) + primary * 5 == center, row
        if width == 320:
            assert op_class == 137 and half == (
                primary - 16 if channel < primary else primary + 16
            )
    return len(rows)


def verify(openwrt, iw, ucode):
    normal = list(cases())
    invalid = [
        ("5g", 36, "abc40+", 5180),
        ("5g", 36, "EHT320", 5180),
        ("6g", 0, "HE40", 0),
        ("6g", 2, "EHT80", 5935),
        ("6g", 233, "EHT40", 7115),
        ("6g", 225, "EHT320", 7075),
        ("5g", 181, "VHT160", 5905),
    ]
    output = arguments(openwrt, ucode, [row[:4] for row in normal] + invalid)
    assert output[len(normal) :] == [None] * len(invalid)
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "parser"
        flags = shlex.split(
            subprocess.check_output(["pkg-config", "--cflags", "libnl-3.0"], text=True)
        )
        subprocess.run(
            [
                "cc",
                "-O2",
                "-ffunction-sections",
                "-fdata-sections",
                "-Wl,--gc-sections",
                *flags,
                "-I",
                iw,
                iw / "util.c",
                "-x",
                "c",
                "-",
                "-o",
                binary,
            ],
            input=PARSER,
            text=True,
            check=True,
        )
        for row, sent in zip(normal, output[: len(normal)], strict=True):
            freq, width, center = row[3:]
            assert sent is not None, row
            set_mesh, mesh, set_ibss, ibss = sent
            assert set_mesh == set_ibss
            assert set_mesh[:5] == ["iw", "dev", "fixture", "set", "freq"]
            params = set_mesh[5:]
            assert mesh == [
                "iw",
                "dev",
                "fixture",
                "mesh",
                "join",
                "test",
                "freq",
                *(params if width else [freq]),
            ], row
            assert ibss == [
                "iw",
                "dev",
                "fixture",
                "ibss",
                "join",
                "test",
                *params,
                "fixed-freq",
            ], row
            parsed = subprocess.check_output([binary, *map(str, params)], text=True)
            assert list(map(int, parsed.split())) == [freq, width, center], (row, params, parsed)
    return {
        "channel_cases": len(normal),
        "ap_centers": check_ap(openwrt, ucode, normal),
        "invalid": len(invalid),
        "iw_source_sha256": sha256((iw / "util.c").read_bytes()).hexdigest(),
        "physical": False,
    }


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openwrt", required=True, type=Path)
    parser.add_argument("--iw", required=True, type=Path, help="Patched iw source tree")
    parser.add_argument("--ucode", default="ucode")
    print(json.dumps(verify(**vars(parser.parse_args())), indent=2))
