"""Exercise r6 switch ageing changes in ARM64 Unicorn.

Compile four pinned DSA functions with matching kernel headers and link
the original MT7530 object. The notifier chain is direct, the other bridge
attributes are stubbed, and the regmap is modeled. No physical switch is used.
"""

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from io import BytesIO
from pathlib import Path

import unicorn as uc
from elftools.elf.elffile import ELFFile
from unicorn import arm64_const as arm

ROOT = Path(__file__).resolve().parents[3]
BASE = 0x400000
CALLS = 0xA00000
STOP = 0xA10000
STACK = 0xB10000


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def chunk(txt, start):
    pos = txt.index(start)
    return txt[pos : txt.index("\n}", pos) + 2] + "\n"


def compile_case(kernel, work, gcc, control):
    pins = json.loads((ROOT / "firmware/tx8-r6.json").read_bytes())["network_files"]
    for name, pin in pins.items():
        if name.startswith(("drivers/net/dsa/", "net/dsa/", "include/net/dsa")):
            assert sha(kernel / name) == pin
    sw = (kernel / "net/dsa/switch.c").read_text()
    ports = (kernel / "net/dsa/port.c").read_text()
    (work / "selection.inc").write_text(
        chunk(sw, "static unsigned int\ndsa_switch_fastest_ageing_time(")
        + chunk(sw, "static int dsa_switch_ageing_time(")
    )
    (work / "port.inc").write_text(
        chunk(ports, "static void dsa_port_switchdev_unsync_attrs(")
        + chunk(ports, "int dsa_port_ageing_time(")
    )
    # Each control reverts one upstream change in this temporary copy only.
    if control:
        path = work / ("selection.inc" if control == "self" else "port.inc")
        old = (
            "if (dp == info->dp)\n\t\t\tcontinue;" if control == "self" else "dp->ageing_time = 0;"
        )
        text = path.read_text()
        assert text.count(old) == 1
        path.write_text(text.replace(old, ""))
    (work / "ageing.c").write_bytes(Path(__file__).with_suffix(".c").read_bytes())
    (work / "Makefile").write_text("obj-m := ageing.o\nccflags-y += -I$(srctree)\n")
    flags = (
        ["LLVM=1"]
        if gcc is None
        else ["CROSS_COMPILE=" + str(gcc / "bin/aarch64-openwrt-linux-musl-")]
    )
    subprocess.run(
        ["make", "-s", "-C", kernel, "ARCH=arm64", *flags, f"M={work}", "ageing.o"], check=True
    )
    obj = kernel / "drivers/net/dsa/mt7530.o"
    copy = work / "driver.o"
    subprocess.run(
        ["llvm-objcopy", "--globalize-symbol=mt7530_set_ageing_time", obj, copy], check=True
    )

    def fields(file):
        el = ELFFile(BytesIO(file.read_bytes()))
        return {s.name: s.data() for s in el.iter_sections() if s["sh_flags"] & 2}

    # Expose the private callback to the test link without touching any
    # allocated byte of the production Kbuild object.
    assert fields(obj) == fields(copy)
    needed = set()
    defined = set()
    for o in (work / "ageing.o", copy):
        elf = ELFFile(BytesIO(o.read_bytes()))
        for z in elf.get_section_by_name(".symtab").iter_symbols():
            if z.name and z["st_info"]["bind"] != "STB_LOCAL":
                (needed if z["st_shndx"] == "SHN_UNDEF" else defined).add(z.name)
    imports = {name: CALLS + 32 * i for i, name in enumerate(sorted(needed - defined))}
    assert "mt7530_set_ageing_time" in defined and "regmap_write" in imports
    assert max(imports.values()) < STOP
    exe = work / "run"
    subprocess.run(
        [
            "ld.lld",
            "-m",
            "aarch64elf",
            "--entry=exercise",
            f"-Ttext={BASE:#x}",
            *[f"--defsym={s}={a:#x}" for s, a in imports.items()],
            work / "ageing.o",
            copy,
            "-o",
            exe,
        ],
        check=True,
    )
    return exe, imports, sha(obj)


def simulate(kernel, exe, imports, control):
    elf = ELFFile(BytesIO(exe.read_bytes()))
    (driver,) = elf.get_section_by_name(".symtab").get_symbol_by_name("mt7530_set_ageing_time")
    callbacks = 0

    def enter(*_):
        nonlocal callbacks
        callbacks += 1

    u = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    u.hook_add(uc.UC_HOOK_CODE, enter, begin=driver["st_value"], end=driver["st_value"])
    u.mem_map(0x200000, 0x400000)
    for seg in elf.iter_segments("PT_LOAD"):
        u.mem_write(seg["p_vaddr"], seg.data())
    u.mem_map(CALLS, 0x20000)
    u.mem_map(STACK - 0x10000, 0x20000)
    u.reg_write(arm.UC_ARM64_REG_SP_EL0, STACK + 0x2000)
    svc = {a: n for n, a in imports.items()}
    X = [getattr(arm, "UC_ARM64_REG_X" + str(i)) for i in range(5)]
    calls = []

    def handle(cpu, pc, size, ctx):
        a, b, c = [cpu.reg_read(reg) for reg in X[:3]]
        name = svc[pc]
        if name == "regmap_write":
            assert a == 0x1800000 and b == 0xA0 and 0x1000 <= c <= 0xFFFFF, (hex(a), b, c)
            calls.append(((c >> 12) + 1) * ((c & 4095) + 1))
            ret = 0
        # The selected kernel and user clock both use 100 ticks/second.
        elif name == "clock_t_to_jiffies":
            ret = a
        elif name == "jiffies_to_msecs":
            ret = a * 10
        else:
            raise ValueError(name)
        cpu.reg_write(X[0], ret)
        cpu.reg_write(arm.UC_ARM64_REG_PC, cpu.reg_read(arm.UC_ARM64_REG_LR))

    u.hook_add(uc.UC_HOOK_CODE, handle, begin=CALLS, end=STOP - 1)
    assert "\nCONFIG_HZ=100\n" in (kernel / ".config").read_text()
    values = (2, 8, 10, 30, 300, 301, 4095, 8193, 65535, 1048576)
    cases = []
    for old in [8, 10, 300]:
        for peer in [0, 8, 10, 30, 300]:
            for leave in [False, True]:
                for requested in (*values, 1, 1048577):
                    cases.append((old, peer, requested, leave, False))
                cases.append((old, peer, 300, leave, True))
    if control == "self":
        cases = [(8, 0, 300, False, False)]
    if control == "leave":
        cases = [(300, 10, 300, True, False)]
    writes = 0
    for old, peer, req, leave, reject in cases:
        calls.clear()
        for reg, param in zip(
            X, [old * 1000, peer * 1000, req * 100, int(leave), int(reject)], strict=True
        ):
            u.reg_write(reg, param)
        u.reg_write(arm.UC_ARM64_REG_SP, STACK)
        u.reg_write(arm.UC_ARM64_REG_LR, STOP)
        u.emu_start(elf.header["e_entry"], STOP, count=30000)
        assert u.reg_read(arm.UC_ARM64_REG_PC) == STOP
        result = u.reg_read(X[0])
        status = -5 if reject else -34 if req < 2 or req > 1048576 else 0
        assert result == (((status & 0xFFFFFFFF) << 32) | (old if status else req) * 1000), (
            req,
            status,
            hex(result),
        )
        if status:
            assert not calls
            continue
        if control:
            assert calls == ([8] if control == "self" else [10]) and callbacks == 1
            return calls[0]
        seconds = min(req, peer) if peer and not leave else req
        # Best timer the driver can encode without exceeding the requested age.
        expected = max(d * (seconds // d) for d in range(2, 257) if 1 <= seconds // d <= 4096)
        assert calls == [expected], (old, peer, req, leave, calls, expected)
        writes += 1
    assert callbacks == writes == 300 and len(cases) == 390
    return {
        "cases": len(cases),
        "driver_calls": callbacks,
        "regmap_writes": writes,
        "rejected_without_write": len(cases) - writes,
    }


def verify(kernel, toolchain):
    kernel = kernel.resolve(strict=True)
    if toolchain:
        toolchain = toolchain.resolve(strict=True)
        os.environ["PATH"] = str(toolchain / "bin") + os.pathsep + os.environ["PATH"]
        os.environ["STAGING_DIR"] = str(toolchain.parent / "target-aarch64_cortex-a53_musl")
    result = {}
    for control in (None, "self", "leave"):
        with tempfile.TemporaryDirectory() as td:
            exe, imports, pin = compile_case(kernel, Path(td).resolve(), toolchain, control)
            stats = simulate(kernel, exe, imports, control)
            if control:
                assert pin == result["mt7530_sha256"]
                result[f"stale_{control}_seconds"] = stats
            else:
                result.update(stats, mt7530_sha256=pin, physical=False, registers_modeled=True)
    return result


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument(
        "--toolchain", type=Path, help="OpenWrt toolchain directory for GCC, otherwise LLVM"
    )
    print(json.dumps(verify(**vars(parser.parse_args())), indent=2))
