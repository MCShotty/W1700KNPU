"""Replay r6 PPE accounting, radio handoffs and MLO binds on OpenWrt GCC objects.

Use a trusted local OpenWrt build and its cross tools. The script reuses compiler
arguments from Kbuild .cmd files, places all new objects in temporary storage,
and requires byte-identical stripped target objects. A second ELF supplies setup
functions that GCC inlines in the normal module. No driver source, build output,
firmware or network device is changed.
"""

import argparse
import json
import os
import shlex
import subprocess
import tempfile
from collections import Counter
from io import BytesIO
from pathlib import Path

import air_kernel
import g2_kernel as g
import ppe_mlo as ppe
from elftools.elf.elffile import ELFFile

ETH = Path("drivers/net/ethernet/airoha")
CONTROL_BASE = 0x600000
CONTROL_SIZE = 0x100000
CONTROL_SYMBOLS = (
    "tx8_start",
    "tx8_dl_start",
    "airoha_ppe_foe_entry_prepare",
    "airoha_ppe_foe_flow_commit_entry",
    "airoha_ppe_foe_flow_remove_entry",
)


def mirror(source, dest, names):
    for name in names:
        path = dest / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to((source / name).resolve(strict=True))


def command(obj, tool):
    line = obj.with_name("." + obj.name + ".cmd").read_text().splitlines()[0]
    args = shlex.split(line.split(":=", 1)[1])
    if args[0] == "ccache":
        args.pop(0)
    if Path(args.pop(0)).name != "aarch64-openwrt-linux-musl-" + tool or args.count("-o") != 1:
        raise ValueError(f"Expected an OpenWrt {tool} invocation for {obj.name}")
    return args


class Build:
    def __init__(self, toolchain, work):
        self.prefix = str(toolchain / "bin/aarch64-openwrt-linux-musl-")
        self.work = work
        self.hashes = {}

    def compare(self, before, after):
        def stripped(obj):
            dest = self.work / "stripped.o"
            subprocess.run([self.prefix + "objcopy", "--strip-debug", obj, dest], check=True)
            return g.digest(dest)

        original = stripped(before)
        if original != stripped(after):
            raise ValueError(f"Stripped Kbuild object changed: {before.name}")
        self.hashes[str(after.relative_to(self.work))] = {
            "kbuild": g.digest(before),
            "with_layouts": g.digest(after),
            "both_stripped": original,
        }

    @staticmethod
    def flags(original, target):
        args = command(original, "gcc")
        if "-g" not in args or "-c" not in args:
            raise ValueError(f"Expected debug information in {original.name}")
        args = [
            arg
            for arg in args
            if arg != "-femit-struct-debug-baseonly" and not arg.startswith("-Wp,-MMD,")
        ]
        args[args.index("-o") + 1] = str(target)
        return args

    def compile(self, source, dest, name, *, controls=False):
        original, target = source / name, dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        args = self.flags(original, target)
        data = None
        if controls:
            # Keep addresses of the otherwise private setup functions. This
            # translation unit is never used as the packet-processing image.
            assert args.pop() == str(ETH / "airoha_ppe.c")
            args.extend(["-I.", "-x", "c", "-"])
            entries = ", ".join("(void *)" + name for name in CONTROL_SYMBOLS)
            data = (
                '#include "drivers/net/ethernet/airoha/airoha_ppe.c"\n'
                "static void *const __used test_entries[] = {" + entries + "};\n"
            )
        subprocess.run([self.prefix + "gcc", *args], cwd=source, input=data, text=True, check=True)
        if not controls:
            self.compare(original, target)

    def tc_fixture(self, kernel):
        # Compile the same direct-route fixture as ppe_mlo.build_rules
        # with this kernel's GCC and flags. It includes the real rule builder.
        obj = self.work / "flowtable.o"
        args = self.flags(kernel / "net/netfilter/nf_flow_table_offload.o", obj)
        assert args.pop() == "net/netfilter/nf_flow_table_offload.c"
        args.extend(["-I.", str(Path(__file__).resolve().with_name("flowtable.c"))])
        subprocess.run([self.prefix + "gcc", *args], cwd=kernel, check=True)
        return obj

    def aggregate(self, source, dest, name, *, controls=False):
        """Replay the Kbuild link with matching objects carrying DWARF layouts."""
        original, target = source / name, dest / name
        args = command(original, "ld")
        response = args.pop()
        if "-r" not in args or not response.startswith("@"):
            raise ValueError(f"Expected a Kbuild .mod file for {name}")
        listing = (source / response[1:]).resolve(strict=True)
        if listing != original.with_suffix(".mod"):
            raise ValueError(f"Unexpected Kbuild input list for {name}")
        args[args.index("-o") + 1] = str(target)
        replaced = []
        for entry in listing.read_text().splitlines():
            obj = (source / entry).resolve(strict=True)
            new = dest / obj.relative_to(source)
            if new.exists():
                replaced.append(obj)
                args.append(new)
            else:
                args.append(obj)
        if not replaced:
            raise ValueError(f"No objects rebuilt in {name}")
        subprocess.run([self.prefix + "ld", *args], cwd=source, check=True)
        if not controls:
            self.compare(original, target)


def with_controls(machine, control_elf, addresses, counts):
    """Run only explicitly named setup calls in a separate guest text range."""
    elf = ELFFile(BytesIO(control_elf.read_bytes()))
    entries = list(elf.get_section_by_name(".symtab").iter_symbols())
    symbols = {s.name: s["st_value"] for s in entries}
    sizes = {s.name: s["st_size"] for s in entries}
    params = [n for n in symbols if n.startswith("tx8_") and "__param_" + n in symbols]
    assert set(CONTROL_SYMBOLS) <= symbols.keys() and params
    segments = []
    for seg in elf.iter_segments("PT_LOAD"):
        addr = seg["p_vaddr"]
        if addr < CONTROL_BASE:
            assert addr == 0x200000 and not seg["p_flags"] & 1
            continue
        assert addr + seg["p_memsz"] <= CONTROL_BASE + CONTROL_SIZE
        segments.append((addr, seg.data()))

    class Guest(machine):
        def call(self, symbol, *args, **kwargs):
            if symbol in self.symbols:
                counts["target"][symbol] += 1
                return super().call(symbol, *args, **kwargs)
            if symbol not in CONTROL_SYMBOLS:
                raise KeyError(symbol)
            assert not self.held and not self.rcu
            counts["control"][symbol] += 1
            if not hasattr(self, "controls_loaded"):
                assert {a: n for a, n in self.services.items() if g.IMPORTS <= a < g.STOP} == {
                    addr: name for name, addr in addresses.items()
                }
                self.u.mem_map(CONTROL_BASE, CONTROL_SIZE)
                for addr, data in segments:
                    self.u.mem_write(addr, data)
                # In the aggregate Ethernet link these accessors are local
                # to each ELF. Route both copies to the same register model.
                for name in ("airoha_rr", "airoha_wr", "airoha_rmw"):
                    if name in addresses:
                        continue
                    assert self.services[self.symbols[name]] == name
                    pc = symbols[name]
                    self.services[pc] = name
                    self.u.hook_add(g.uc.UC_HOOK_CODE, self.service, begin=pc, end=pc)
                self.controls_loaded = True

            # Each call is synchronous. The fixture's PPE tables, register
            # model and imports are shared. Mirror the read-only parameters
            # and let the normal lock/RCU checks see the called image.
            primary = self.symbols
            for name in params:
                assert sizes[name] in (1, 4)
                self.put(symbols[name], self.get(primary[name], sizes[name]), sizes[name])
            try:
                self.symbols = symbols
                result = super().call(symbol, *args, **kwargs)
                for name in params:
                    assert self.get(symbols[name], sizes[name]) == self.get(
                        primary[name], sizes[name]
                    )
                return result
            finally:
                self.symbols = primary

    return Guest


def accounting(build, kernel):
    target = build.work / "target"
    control = build.work / "control"
    spec = json.loads((g.ROOT / "firmware/tx8-r6.json").read_bytes())
    sources = {Path(n) for n in spec["network_files"]} | {ETH / k for k in spec["ppe_sources"]}
    for directory in (target, control):
        mirror(kernel, directory, [*sorted(sources), ".config", "include/generated/asm-offsets.h"])
        build.compile(kernel, directory, ETH / "airoha_ppe.o", controls=directory == control)
    extra, addresses, _ = g.link(control, control, text_addr=CONTROL_BASE)
    counts = {"target": Counter(), "control": Counter()}
    guest = with_controls(g.Machine, extra, addresses, counts)
    report = g.verify(target, target, machine=guest)
    assert counts["target"]["airoha_ppe_check_skb"] and counts["target"]["airoha_tx8_snapshot"]
    return {"accounting": report, "calls_by_image": counts, "control_elf_sha256": g.digest(extra)}


def radio_replay(build, kernel, radio, pair):
    objects = build.work / "mt76"
    spec = json.loads((g.ROOT / "firmware/tx8-r6.json").read_bytes())
    mirror(radio, objects, spec["radio_files"])
    for name in ("tx.o", "mt7996/mac.o", "mt7996/mcu.o", "mt7996/main.o"):
        build.compile(radio, objects, name)
    for name in ("mt76.o", "mt7996/mt7996e.o"):
        build.aggregate(radio, objects, name)
    guest = build.work / "radio"
    air_kernel.link(guest, objects, kernel=kernel)
    air_kernel.layout(guest)
    return air_kernel.run(guest, pair, selector_only=pair is None)


def mlo(build, kernel, wireless, pair):
    target, control = build.work / "target", build.work / "control"
    for obj in ("airoha_eth.o", "airoha_ppe_debugfs.o"):
        build.compile(kernel, target, ETH / obj)
    build.aggregate(kernel, target, ETH / "airoha-eth.o")
    build.aggregate(kernel, control, ETH / "airoha-eth.o", controls=True)

    backports = build.work / "backports"
    spec = json.loads((g.ROOT / "firmware/tx8-r6.json").read_bytes())
    mirror(
        wireless,
        backports,
        [*spec["wireless_files"], "net/mac80211/mac80211.o", "net/wireless/cfg80211.o"],
    )
    for obj in ("net/mac80211/iface.o", "net/wireless/util.o"):
        build.compile(wireless, backports, obj)
    work = build.work / "admission"
    air_kernel.link(work, build.work / "mt76", wireless=backports, kernel=kernel)
    air_kernel.layout(work)
    radio = air_kernel.run(work, None, ppe_callback=(g.PPE, g.SKB))

    tc = build.tc_fixture(kernel)
    primary, imports, _ = g.link(target, work, ethernet=True, flowtable=tc)
    extra, addresses, _ = g.link(
        control, control, ethernet=True, flowtable=tc, text_addr=CONTROL_BASE
    )
    assert imports == addresses
    counts = {"target": Counter(), "control": Counter()}
    machine = with_controls(ppe.MultiLink, extra, addresses, counts)

    def guest(**kwargs):
        return machine(primary, imports, pair, radio, **kwargs)

    result = ppe.scenarios(guest, radio)
    for symbol in (
        "test_route",
        "airoha_qdma_rx_napi_poll",
        "airoha_ppe_check_skb",
        "airoha_tx8_snapshot",
    ):
        assert counts["target"][symbol], symbol
    result.update(
        calls_by_image=counts, control_elf_sha256=g.digest(extra), tc_fixture_sha256=g.digest(tc)
    )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument(
        "--toolchain", required=True, type=Path, help="OpenWrt toolchain directory"
    )
    parser.add_argument("--mt76", type=Path, help="Also run the TXQ selector in this mt76 tree")
    parser.add_argument("--pair", type=Path, help="Include handoffs using this checked r6 pair")
    parser.add_argument("--wireless", type=Path, help="Also replay PPE binds with these backports")
    args = parser.parse_args()
    if args.pair and not args.mt76:
        parser.error("--pair requires --mt76")
    if args.wireless and not args.pair:
        parser.error("--wireless requires --mt76 and --pair")
    with tempfile.TemporaryDirectory() as tmp:
        toolchain = args.toolchain.resolve(strict=True)
        os.environ["PATH"] = str(toolchain / "bin") + os.pathsep + os.environ["PATH"]
        build = Build(toolchain, Path(tmp))
        kernel = args.kernel.resolve(strict=True)
        report = accounting(build, kernel)
        if args.mt76:
            report["radio"] = radio_replay(
                build, kernel, args.mt76.resolve(strict=True), args.pair
            )
        if args.wireless:
            report["ppe_mlo"] = mlo(build, kernel, args.wireless.resolve(strict=True), args.pair)
        report.update(objects=build.hashes, physical=False)
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    main()
