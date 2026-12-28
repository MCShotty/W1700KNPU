"""Read factory option 5 and execute its TX selector. Never load modules into Linux."""

from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn.arm64_const import (
    UC_ARM64_REG_X0 as X,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_PC,
)

ROOT = Path(__file__).resolve().parents[4]
IMAGE = "33b3f9238ba18c2b7f49a1f174692357e078afa57f96b0c09abf63b3ed052051"
PINS = {
    "qdma_lan": "cad7c2494eaeb9883bc0596839f17d650ab4ce93179c8271b91ae0f9953c02c2",
    "qdma_wan": "711cb5e8a1c7971b0eaee361382d9002e742696567d19131f03688259b933f11",
    "fe_core": "8571f3969246a8524edc66924600e82cb80f0cde365e80de2bd73d91b5ea60e7",
    "mt7990": "502cd4b1ddab60b5a23a0d4d904f49ddae795dfa09154d70b63f933add323f81",
    "mt7991": "ae97aef1644033f47edc50994dc70f583e0d91abc0d460aa221147c0d8e96222",
    "mtk_pci": "c71b2073eeb2498c05c5e42bb5ceaf3df664cff42bf0b0740eb6152458e0857b",
    "mtk_hwifi": "6d82ba02d96d638da9e80592a63e31c09d2f8603620066b604c1702d1171c8f7",
    "hostadpt": "eef9e68ff3c7ef603ac36506dfdd0db832ad55cd3e17b709f46087ab9deba261",
    "hw_nat": "894b91053435a85fa44abb62bfe218c50ffc316f2a2252a75c0d1847f527f200",
    "mt_wifi": "40c8f974ad7317776f602c069c009d1f0d5d939d622ccdee275423fad1e35cb0",
    "npu": "fecef1a24531765da1243de773ee7e9bb5b20ff47f1ad3b3736e1f09e9db088e",
}


def inputs(work, profiles=None):
    manifest = ROOT / "research/stock/WXK001-05.00.30.82.bin.parts.json"
    image = work / "factory.bin"
    subprocess.run(
        ["python3", ROOT / "tools/restore_artifact.py", manifest, "--output", image],
        stdout=subprocess.DEVNULL,
        check=True,
    )
    assert sha256(image.read_bytes()).hexdigest() == IMAGE

    def extract(path):
        return subprocess.check_output(
            ["unsquashfs", "-processors", "1", "-o", "3565872", "-cat", image, path]
        )

    assert extract("etc/modules.d/64-mt7990").split() == [
        b"mt7990",
        b"option_type=5",
        b"rro_enable=Y",
        b"intr_option_set=0",
    ]
    assert extract("etc/modules.d/64-mt7991").strip() == b"mt7991"
    assert b"NPU_EN=3" in extract("etc/wireless/mediatek/mt7990.1.dat").splitlines()
    assert b"INDEX0_profile_path=/etc/wireless/mediatek/mt7990.1.dat" in extract(
        "etc/wireless/l1profile.dat"
    )
    for n, channel in enumerate((6, 36, 37)):
        conf = f"/etc/wireless/mediatek/mt7990.b{n}.dat"
        assert f"BN{n}_profile_path={conf}".encode() in extract(
            "etc/wireless/mediatek/mt7990.1.dat"
        )
        payload = extract(conf[1:])
        if profiles is not None:
            profiles.append(payload)
        data = payload.splitlines()
        assert f"Channel={channel}".encode() in data
        assert any(s.startswith(f"WirelessMode={22 + n};".encode()) for s in data)

    modules = {}
    for name, digest in PINS.items():
        blob = extract("lib/modules/5.4.55/" + name + ".ko")
        assert sha256(blob).hexdigest() == digest
        modules[name] = ELFFile(BytesIO(blob))
    return modules


def section(e, name):
    return e.get_section_by_name(name).data()


def sym(e, name):
    (s,) = e.get_section_by_name(".symtab").get_symbol_by_name(name)
    return s["st_value"], s["st_size"]


def target(e, sec, off):
    rel = e.get_section_by_name(".rela" + sec)
    (r,) = [r for r in rel.iter_relocations() if r["r_offset"] == off]
    assert r["r_info_type"] == 257  # AArch64 ABS64
    s = e.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
    return e.get_section(s["st_shndx"]).name, s["st_value"] + r["r_addend"]


def label(e, sec, off):
    name, start = target(e, sec, off)
    return section(e, name)[start:].split(b"\0", 1)[0].decode()


PCI, BUS, OPT, RODATA, DATA = 0x100000, 0x120000, 0x150000, 0x160000, 0x170000
STOP, OUT, STACK = 0x190000, 0x191000, 0x1FF000
TRANS = (0x180000, 0x184000)


def put(u, addr, val, size=8):
    u.mem_write(addr, int(val).to_bytes(size, "little"))


def get(u, addr, size=8):
    return int.from_bytes(u.mem_read(addr, size), "little")


def execute(u, begin, end=STOP):
    u.reg_write(UC_ARM64_REG_LR, STOP)
    u.reg_write(UC_ARM64_REG_SP, STACK)
    u.emu_start(begin, end, count=2000)
    assert u.reg_read(UC_ARM64_REG_PC) == end
    return u.reg_read(X) & 0xFFFFFFFF


def call(u, begin, *args):
    for i, v in enumerate(args):
        u.reg_write(X + i, v)
    return execute(u, begin)


def load_pci(u, e):
    # Apply only the linked ADRP and low-12 relocations reached in these three
    # leaf predicates and the bus callback. No instruction hooks or host answers.
    u.mem_write(PCI, section(e, ".text"))
    u.mem_write(RODATA, section(e, ".rodata")[:17])
    opt, _ = sym(e, "g_npu_used_opt_type")
    put(u, DATA + opt, 5, 1)
    rel = e.get_section_by_name(".rela.text")
    count = 0
    for r in rel.iter_relocations():
        off = r["r_offset"]
        if off not in (0x858, 0x85C, 0x4E80, 0x4E84, 0x4F30, 0x4F34, 0x5060, 0x5068):
            continue
        s = e.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        address = {".rodata": RODATA, ".data": DATA}[e.get_section(s["st_shndx"]).name]
        address += s["st_value"] + r["r_addend"]
        assert address == (RODATA if off < 0x900 else DATA + opt)
        pc = PCI + off
        word = get(u, pc, 4)
        if r["r_info_type"] == 275:
            d = (address >> 12) - (pc >> 12)
            word |= ((d & 3) << 29) | ((d >> 2) << 5)
        else:
            assert r["r_info_type"] in (277, 278)
            word |= (address & 4095) << 10
        put(u, pc, word, 4)
        count += 1
    assert count == 8
    ops, _ = sym(e, "pci_dma_ops")
    assert target(e, ".data", ops + 0x88) == (".text", 0x844)


def configure(u, e, side):
    # Use the queue records reached through each actual selected profile.
    t = TRANS[side]
    options, n = sym(e, "mt7990_chip_opt_tbl")
    assert n == 8 * 96 and label(e, ".data", options + 5 * 96) == "AN7581"
    profile, _ = sym(e, f"mt799{side}_pci_wa_profile")
    assert target(e, ".data", 8) == (".data", profile)
    layout = "txq_wa_layout" + ("_pcie1" if side else "")
    base, size = sym(e, layout)
    assert target(e, ".data", profile) == (".rodata", base)
    ops, chip, ctx, rings = t + 0x1000, t + 0x1200, t + 0x1400, t + 0x2000
    put(u, t + 0x40, chip)
    put(u, t + 0x68, ops)
    put(u, ops + 0x88, PCI + 0x844)
    put(u, chip + 0x78, ctx)
    put(u, chip + 0x69C, 5, 1)
    put(u, ctx + 0x50, OPT + 0x2000)
    u.mem_write(OPT + 0x2000, section(e, ".data")[options : options + n])
    put(u, t + 0xBA6, size // 56, 1)
    put(u, t + 0xBB8, rings)
    rows = {}
    for i in range(size // 56):
        row = base + 56 * i
        kind, reg = struct.unpack_from("<II", section(e, ".rodata"), row)
        p = rings + 0x2C0 * i
        put(u, p, kind, 4)
        put(u, p + 12, reg, 4)
        if not kind:
            stride, depth = struct.unpack_from("<IH", section(e, ".rodata"), row + 24)
            rows[p] = dict(
                name=label(e, ".rodata", row + 40),
                reg=hex(reg),
                depth=depth,
                stride=stride,
            )
    # Execute the option setter loop, excluding printk and interrupt setup.
    # Distinct entry registers are live at the two compiler-generated sites.
    if side:
        u.mem_write(OPT + 0x1000, section(e, ".text"))
        u.reg_write(X, t)
        execute(u, OPT + 0x1014, OPT + 0x10F0)
    else:
        u.mem_write(OPT, section(e, ".text.unlikely"))
        for reg, val in [(19, chip), (20, t), (21, 96), (23, 0), (26, 0), (28, 0x2C0)]:
            u.reg_write(X + reg, val)
        execute(u, OPT + 0x8C, OPT + 0x118)
    for p, row in rows.items():
        row.update(mask=get(u, p + 0x70, 1), ac_mask=get(u, p + 0x72, 1))
    return rows


def probe(modules):
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    u.mem_map(PCI, 0x100000)
    pci = modules["mtk_pci"]
    load_pci(u, pci)
    bus = modules["mtk_hwifi"]
    u.mem_write(BUS, section(bus, ".text"))
    walk = BUS + sym(bus, "mtk_bus_get_txq")[0]
    rows = {}
    for side in (0, 1):
        rows.update(configure(u, modules[f"mt799{side}"], side))
    put(u, TRANS[0] + 0x48, TRANS[1])
    for p, row in rows.items():
        for name, key in (
            ("npu_allowed_ring", "allowed"),
            ("npu_get_pcie_index", "pci"),
            ("npu_band_trans_bit2num", "selector"),
        ):
            row[key] = call(u, PCI + sym(pci, name)[0], 0, p)
        # The TX caller turns the selector into the actual host-adapter group.
        u.reg_write(X, row["selector"])
        u.reg_write(X + 26, 5)
        execute(u, PCI + 0x7154, PCI + 0x7170)
        row["group"] = u.reg_read(X + 25)
    # Queue +0x70 is a bit mask, not a single band number. Confirm the bit
    # test against the actual two-transport callback for all traffic IDs.
    choices = {}
    for band in range(3):
        selected = set()
        for tid in range(17):
            put(u, OUT, 0)
            assert call(u, walk, TRANS[0], band, tid, OUT, OUT + 8) == 0
            p = get(u, OUT)
            assert p in rows and rows[p]["allowed"] and TRANS[rows[p]["pci"]] == get(u, OUT + 8)
            selected.add(p)
        (only,) = selected
        choices[str(band)] = rows[only]
    assert [r["mask"] for r in rows.values()] == [1, 0, 6, 0]
    assert [r["allowed"] for r in rows.values()] == [1, 0, 1, 0]
    assert [r["group"] for r in choices.values()] == [0, 1, 1]
    assert [r["depth"] for r in choices.values()] == [512, 1024, 1024]
    assert [r["reg"] for r in choices.values()] == ["0xd4420", "0xd8450", "0xd8450"]
    # Execute the normal TXP and alternate token format up to the NAT hook.
    # Check BSS and station independently of the one-bit group (bit 11).
    for band, route in choices.items():
        for fmt in (0, 2):
            for wcid in (1, 511, 2047):
                token, txwi = OUT + 256, OUT + 512
                u.reg_write(X + 19, token)
                u.reg_write(X + 25, route["group"])
                u.reg_write(X + 27, txwi)
                put(u, txwi, fmt << 19, 4)
                put(u, txwi + 36, ((wcid if not fmt else 0) << 8) | (int(band) + 1), 4)
                put(u, txwi + 42, wcid, 2)
                put(u, token + 0x88, 0)
                execute(u, PCI + 0x717C, PCI + 0x71D8)
                assert get(u, STACK + 0x6C, 2) == wcid | (route["group"] << 11)
                assert (
                    get(u, STACK + 0x6E, 2) == 0x7274 and get(u, STACK + 0x70, 1) == int(band) + 1
                )
    # Losing the second transport must not silently move 5 GHz to group 0.
    put(u, TRANS[0] + 0x48, 0)
    for band in (1, 2):
        assert call(u, walk, TRANS[0], band, 0, OUT, OUT + 8) != 0
    assert call(u, walk, TRANS[0], 3, 0, OUT, OUT + 8) != 0
    assert call(u, walk, TRANS[0], 0, 17, OUT, OUT + 8) != 0
    return dict(
        queues=list(rows.values()),
        bands=choices,
        tid_cases=51,
        invalid_cases=4,
        nat_metadata_cases=18,
        factory_image=IMAGE,
        modules=PINS,
        option=5,
        hardware=False,
        scope="AArch64 option loops, PCI predicates, TX group conversion and bus walk with modeled queue storage.",
    )


def run():
    with tempfile.TemporaryDirectory() as folder:
        return probe(inputs(Path(folder)))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    print(json.dumps(run(), indent=2))
