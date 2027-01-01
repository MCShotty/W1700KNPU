"""Run the unmodified Gemtek MLD setup, MAC TXD and HIF TXP builders.

Only the exposed ARM64 host driver is run. The radio, queue arbitration,
driver peer table and DMA mapping are not emulated by these three routines.
"""

import struct
from itertools import permutations
from hashlib import sha256

import factory
from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_MODE_ARM,
    UC_PROT_EXEC,
    UC_PROT_READ,
    Uc,
)
from unicorn import arm64_const as arm

X = [getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(31)]
CTX, MLD, OUT, ZERO, STACK, END = 0x110000, 0x120000, 0x140000, 0x150000, 0x160000, 0x170000
PEERS = [0x200000 + n * 0x8000 for n in range(3)]
VIFS = [p + 0x5000 for p in PEERS]
# Permute membership independently of physical-band number and assignment.
IDS = (7, 2, 12)
WCIDS = (0x101, 0x142, 0x183)
BSS = (17, 23, 31)


class Guest:
    def __init__(self, elf, names, extra=None):
        self.elf = elf
        self.cpu = u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        u.mem_map(0x1000, 0xC0000, UC_PROT_READ | UC_PROT_EXEC)
        u.mem_map(0x100000, 0x120000)
        text = factory.section(elf, ".text")
        funcs = {name: factory.sym(elf, name) for name in names}
        funcs.update(extra or {})
        self.entry = {n: s for n, (s, _) in funcs.items()}
        for start, length in funcs.values():
            u.mem_write(start, text[start : start + length])
        self.services = {}
        sym = elf.get_section_by_name(".symtab")
        for r in elf.get_section_by_name(".rela.text").iter_relocations():
            pc = r["r_offset"]
            if not any(s <= pc < s + n for s, n in funcs.values()):
                continue
            name = sym.get_symbol(r["r_info_sym"]).name
            if r["r_info_type"] == 283:  # R_AARCH64_CALL26
                self.services[pc] = name
            if r["r_info_type"] == 275:  # ADRP, modeled data and debug globals
                self.services[pc] = ("data", text[pc] & 31)
        for pc in self.services:
            self.trap(pc)

    def trap(self, pc):
        self.cpu.hook_add(UC_HOOK_CODE, self.step, begin=pc, end=pc)

    def put(self, addr, n, size=8):
        self.cpu.mem_write(addr, n.to_bytes(size, "little"))

    def get(self, addr, size=4):
        return int.from_bytes(self.cpu.mem_read(addr, size), "little")

    def step(self, u, pc, size, arg):
        a, b, c = [u.reg_read(x) for x in X[:3]]
        service = self.services[pc]
        result = 0
        if isinstance(service, tuple):
            u.reg_write(X[service[1]], ZERO)
            u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)
            return
        if service == "get_mld_entry_by_mac":
            result = MLD
        elif service == "hc_get_peer_mld":
            assert b in WCIDS
            u.mem_write(c, struct.pack("<II", *self.pair))
        elif service == "os_move_mem":
            assert c == 6
            u.mem_write(a, bytes(u.mem_read(b, c)))
            result = a
        elif service == "dma_map":
            assert c == 1200
            result = 0x12345000
        else:
            assert service in (
                "printk",
                "is_amsdu_capable",
                "bmac_dump_txd",
                "bmac_dump_hif_txp",
            ), service
        u.reg_write(X[0], result)
        u.reg_write(arm.UC_ARM64_REG_LR, pc + 4)
        u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)

    def run(self, name, *args):
        u = self.cpu
        u.mem_write(OUT, bytes(256))
        for reg, val in zip(X, args):
            u.reg_write(reg, val)
        u.reg_write(arm.UC_ARM64_REG_LR, END)
        u.reg_write(arm.UC_ARM64_REG_SP, STACK)
        u.emu_start(self.entry[name], END, count=5000)
        assert u.reg_read(arm.UC_ARM64_REG_PC) == END
        return u.reg_read(X[0])


def station_records(elf):
    g = Guest(elf, ["UniCmdStaRecMldSetup"])
    assert g.entry["UniCmdStaRecMldSetup"] == 0xAAF60
    g.put(CTX + 0xD0, PEERS[0])
    g.put(MLD + 0x10, 0x887766554402, 6)  # synthetic MLD address
    g.put(MLD + 0x40, WCIDS[0], 2)
    g.put(MLD + 0x43, 3, 1)
    for n, link in enumerate(IDS):
        g.put(MLD + 0x48 + 8 * link, PEERS[n])
        g.put(PEERS[n] + 8, VIFS[n])
        g.put(PEERS[n] + 0x1FE, WCIDS[n], 2)
        g.put(PEERS[n] + 0x4099, 1, 1)
        g.put(VIFS[n] + 0x2829, BSS[n], 1)
    records = 0
    for pair in permutations(WCIDS, 2):
        g.pair = pair
        assert g.run("UniCmdStaRecMldSetup", 0, CTX, 0, OUT) == 0
        assert g.get(OUT) == 0x00200020
        assert (g.get(OUT + 10, 2), g.get(OUT + 12, 2), g.get(OUT + 14, 2)) == (*pair, WCIDS[0])
        assert g.get(OUT + 16, 1) == 3
        assert [(g.get(OUT + 20 + i * 4, 2), g.get(OUT + 22 + i * 4, 1)) for i in range(3)] == [
            (WCIDS[n], BSS[n]) for n in sorted(range(3), key=lambda i: IDS[i])
        ]
        records += 1
    return records


def init_tx(g):
    # Model the DMA service called by the HIF builder, not an operation on real memory.
    g.services[0x68F4] = "dma_map"
    g.trap(0x68F4)
    tx, params, skb, chip = CTX + 0x1000, CTX + 0x2000, CTX + 0x3000, CTX + 0x4000
    g.put(CTX + 0x78, chip)
    g.put(chip + 0x38, chip)
    for n in range(3):
        p = PEERS[n]
        v = VIFS[n]
        g.put(p + 8, WCIDS[n], 4)
        g.put(p + 0x10, v)
        g.put(p + 0x18, MLD)
        g.put(v + 8, BSS[n], 4)
        g.put(v + 12, n + 5, 1)
        g.put(v + 0x38, v + 0x200)
        g.put(v + 0x200, n, 1)
        g.put(v + 0x40, v + 0x300)
        g.put(v + 0x304, 0xFF, 4)
        g.put(MLD + 0x88 + 8 * n, p)
    g.put(MLD, 3, 1)
    g.put(tx + 0x10, skb)
    g.put(params + 0x10, skb)
    g.put(skb + 0x70, 1200, 4)
    g.put(tx + 0x70, OUT)
    return tx, params


def role_changes(elf):
    """Follow the stock update call into its local helper, then issue data
    via the two real builders. A host role change is not a radio ACK.
    """
    update = "mtk_wsys_update_mld_sta_mld_id"
    txd, txp = "bmac_write_mac_txd", "bmac_write_hif_txp"
    g = Guest(elf, [update, txd, txp], extra={"replace_link": (0x80D0, 0xE8)})
    assert g.entry[update] == 0x8B40
    code = factory.section(elf, ".text")
    for pc in (0x8B50, 0x8F10):
        branch = struct.unpack_from("<i", code, pc)[0]
        assert branch & 0xFC000000 == 0x94000000
        imm = branch & 0x3FFFFFF
        assert pc + 4 * ((imm ^ (1 << 25)) - (1 << 25)) == 0x80D0
    tx, params = init_tx(g)
    counts = {"promote": 0, "unchanged": 0, "collapse": 0, "paired_descriptors": 0}
    for p, s, unused in permutations(range(3)):
        for three in (False, True):
            for leaving in (p, s, unused):
                g.put(MLD, 2 + three, 1)
                g.put(MLD + 0x20, PEERS[p])
                g.put(MLD + 0x28, PEERS[s])
                g.put(MLD + 0x88 + unused * 8, PEERS[unused] if three else 0)
                assert g.run(update, MLD, PEERS[leaving]) == 0
                a, b = p, s
                if leaving == p:
                    a = unused if three else s
                if leaving == s:
                    b = unused if three else p
                assert (g.get(MLD + 0x20, 8), g.get(MLD + 0x28, 8)) == (PEERS[a], PEERS[b])
                counts[
                    "unchanged" if leaving == unused else "promote" if three else "collapse"
                ] += 1
                for tid in range(8):
                    peer = (a, b)[tid & 1]
                    g.put(tx + 0x78, PEERS[a])
                    g.put(params + 0x30, tid, 1)
                    g.put(params + 0x28, 0, 4)
                    g.run(txd, CTX, PEERS[a], tx, params)
                    assert g.get(OUT + 4) & 4095 == WCIDS[peer]
                    g.run(txp, CTX, tx, params)
                    assert (
                        g.get(OUT + 0x25, 2) == WCIDS[peer] and g.get(OUT + 0x24, 1) == BSS[peer]
                    )
                    counts["paired_descriptors"] += 1
    return counts


def role_fields(elf):
    """Read the vendor decoder's actual names, masks and shifts from ELF
    relocations. Related stations and the two dispatch roles are distinct.
    """
    data = factory.section(elf, ".rodata")
    names = factory.section(elf, ".rodata.str1.8")
    strings = elf.get_section_index(".rodata.str1.8")
    symbols = elf.get_section_by_name(".symtab")
    fields = {}
    for rel in elf.get_section_by_name(".rela.rodata").iter_relocations():
        at = rel["r_offset"]
        if not (0x121F8 <= at <= 0x12468 or 0x12810 <= at <= 0x12888):
            continue
        sym = symbols.get_symbol(rel["r_info_sym"])
        if sym["st_shndx"] != strings:
            continue
        pos = sym["st_value"] + rel["r_addend"]
        name = names[pos : names.index(b"\0", pos)].decode()
        fields[at] = (name, *struct.unpack_from("<II", data, at + 8))
    for offset in (0x121F8, 0x12810):
        for i, label in enumerate(("PRI_MLD_BAND", "SEC_MLD_BAND")):
            base = offset + i * 72
            shift = 16 * i
            assert fields[base] == (f"RELATED_IDX{i}", 4095 << shift, shift)
            assert fields[base + 24] == (f"RELATED_BAND{i}", 3 << (shift + 12), shift + 12)
            assert fields[base + 48] == (label, 3 << (shift + 14), shift + 14)
    for i in range(8):
        assert fields[0x122A0 + 24 * i] == (f"DISPATCH_POLICY{i}", 3 << (i * 2), i * 2)
    assert fields[0x12408] == ("STR_BITMAP", 7 << 29, 29)
    return {
        "role_word_copies": 2,
        "band_roles": ["PRI_MLD_BAND", "SEC_MLD_BAND"],
        "str_bitmap_bits": 3,
        "dispatch_fields": 8,
        "dispatch_width": 2,
    }


def descriptors(elf):
    g = Guest(elf, ["bmac_write_mac_txd", "bmac_write_hif_txp"])
    assert g.entry == {"bmac_write_mac_txd": 0x6120, "bmac_write_hif_txp": 0x68A4}
    tx, params = init_tx(g)
    cases = [0, 0]
    for p, s, air in permutations(range(3)):
        g.put(MLD + 0x20, PEERS[p])
        g.put(MLD + 0x28, PEERS[s])
        for fixed in (0, 1):
            for tid in range(8):
                g.put(tx + 0x78, PEERS[air])
                g.put(params + 0x30, tid, 1)
                g.put(params + 0x28, fixed << 21, 4)
                selected = air if fixed else (p, s)[tid & 1]
                g.run("bmac_write_mac_txd", CTX, PEERS[air], tx, params)
                assert g.get(OUT + 4) & 4095 == WCIDS[selected]
                assert (g.get(OUT + 20) >> 15) & 1 == fixed
                if fixed:
                    assert (g.get(OUT + 4) >> 12) & 3 == air
                g.run("bmac_write_hif_txp", CTX, tx, params)
                assert g.get(OUT + 0x25, 2) == WCIDS[selected]
                assert g.get(OUT + 0x24, 1) == BSS[selected]
                cases[fixed] += 1
    return cases


def radio_images(tree, module):
    """Report public download metadata only, for the matched, normal images."""
    images = {}

    def record(name, blob, count):
        # mt76_connac2_fw_trailer and mt76_connac2_fw_region, both packed.
        # Region data can be followed by padding and other metadata.
        assert blob[-34] == count
        start = len(blob) - 36 - 40 * count
        date = blob[-19:-4].rstrip(b"\0").decode("ascii")
        assert len(date) == 14 and date.isnumeric()
        regions = [struct.unpack_from("<IB", blob, start + 40 * i + 20) for i in range(count)]
        assert all(size for size, _ in regions) and sum(n for n, _ in regions) <= start
        assert all(flags & 1 for _, flags in regions)  # FW_FEATURE_SET_ENCRYPT
        images[name] = dict(build=date, encrypted_regions=count, sha256=sha256(blob).hexdigest())

    for role, symbol, count in (
        ("wm", "mt7990_FirmwareImage_1_1", 9),
        ("wa", "mt7990_WA_FirmwareImage_1_1", 3),
    ):
        (s,) = module.get_section_by_name(".symtab").get_symbol_by_name(symbol)
        start = s["st_value"]
        rodata = module.get_section(s["st_shndx"]).data()
        record("factory_" + role, rodata[start : start + s["st_size"]], count)
    for role, count in (("wm", 9), ("wa", 3), ("dsp", 6)):
        record("r6_" + role, (tree / "firmware/mt7996" / f"mt7996_{role}.bin").read_bytes(), count)
    return images


def verify(modules):
    records = station_records(modules["mt_wifi"])
    auto, fixed = descriptors(modules["mtk_hwifi"])
    return {
        "setup": records,
        "roles": role_changes(modules["mtk_hwifi"]),
        "fields": role_fields(modules["mt_wifi"]),
        "automatic": auto,
        "fixed": fixed,
        "scope": "Stock ARM64 descriptor generation with modeled peer records, no radio MCU.",
    }
