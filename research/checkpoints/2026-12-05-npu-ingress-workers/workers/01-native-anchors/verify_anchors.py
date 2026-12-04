"""Read-only verifier for the standalone GNU RV32 anchor build (stdlib only)."""
import argparse
from pathlib import Path
import struct
from typing import NamedTuple


SPANS = (("b928", 0x8400b928, 0x26), ("baae", 0x8400baae, 0x28))
GETTER = "anchor_lookup_5200"
DIAG = "anchor_diag_48f4"
DESC = "anchor_pcie_desc_base_word"
FMT = "anchor_pcie_desc_format"
BUF = "anchor_rx_buffer_base_word"
ABS = {GETTER: 0x84005200, DIAG: 0x840048f4, DESC: 0x3e9030fc,
       FMT: 0x8401c688, BUF: 0x3e901f3c}

# GNU ELF relocation numbers. An integer target below denotes a local
# section-relative offset (the HI site for a LO relocation).
BRANCH, JAL, HI20, LO12_I, LO12_S = 16, 17, 23, 24, 25
RELOCS = {
    "b928": {0x06: (JAL, GETTER), 0x0e: (HI20, DESC), 0x12: (LO12_S, 0x0e),
             0x18: (HI20, FMT), 0x1c: (LO12_I, 0x18), 0x22: (JAL, DIAG)},
    "baae": {0x06: (JAL, GETTER), 0x0a: (HI20, BUF), 0x0e: (LO12_S, 0x0a)},
}


class CheckError(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise CheckError(message)


class Section(NamedTuple):
    name: int
    kind: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    align: int
    entsize: int


class Symbol(NamedTuple):
    name: str
    value: int
    size: int
    info: int
    section: int


def string_at(data, off):
    return data[off:data.index(b"\0", off)].decode("ascii")


class Elf32:
    def __init__(self, path, expected_type):
        self.blob = Path(path).read_bytes()
        (ident, kind, machine, version, self.entry, phoff, shoff, flags,
         ehsize, phentsize, phnum, shentsize, shnum, shstridx) = struct.unpack_from(
            "<16sHHIIIIIHHHHHH", self.blob)
        need(ident[:7] == b"\x7fELF\x01\x01\x01" and ehsize == 52
             and (kind, machine, version) == (expected_type, 243, 1),
             f"{path}: wrong ELF class, endianness, machine or type")
        need(flags == 1, f"{path}: expected RVC and soft-float ILP32")
        need(shentsize == 40 and 0 < shstridx < shnum, "bad section table")
        need(not phnum or phentsize == 32, "bad program header table")
        self.sections = [Section(*struct.unpack_from("<10I", self.blob, shoff + 40*i))
                         for i in range(shnum)]
        self.phdrs = [struct.unpack_from("<8I", self.blob, phoff + 32*i)
                      for i in range(phnum)]
        shstr = self.data(self.sections[shstridx])
        self.names = [string_at(shstr, sec.name) for sec in self.sections]
        ids = [i for i, sec in enumerate(self.sections) if sec.kind == 2]  # SHT_SYMTAB
        need(len(ids) == 1, "expected one full symbol table; do not strip the ELF")
        self.symtab_index = ids[0]
        tab = self.sections[self.symtab_index]
        need(tab.entsize == 16, "bad ELF32 symbol width")
        strings = self.data(self.sections[tab.link])
        self.symbols = [Symbol(string_at(strings, n), val, size, info, idx)
                        for n, val, size, info, _, idx in
                        struct.iter_unpack("<IIIBBH", self.data(tab))]

    def data(self, sec):
        need(sec.kind != 8 and sec.offset + sec.size <= len(self.blob),
             "section is not backed by the stated file span")
        return self.blob[sec.offset:sec.offset + sec.size]

    def section(self, name):
        need(self.names.count(name) == 1, f"expected one section named {name}")
        idx = self.names.index(name)
        return idx, self.sections[idx]

    def symbol(self, name):
        matches = [sym for sym in self.symbols if sym.name == name]
        need(len(matches) == 1, f"expected one symbol named {name}")
        return matches[0]


def verify_object(path):
    elf = Elf32(path, 1)  # ET_REL
    for tag, _, length in SPANS:
        name = f".text.anchor.{tag}"
        idx, sec = elf.section(name)
        need((sec.kind, sec.flags & 7, sec.addr, sec.size) == (1, 6, 0, length),
             f"{name}: wrong input span")
        rels = [r for r in elf.sections if r.kind in (4, 9) and r.info == idx]
        need(len(rels) == 1, f"{name}: expected one relocation section")
        rel = rels[0]
        need((rel.kind, rel.entsize, rel.link) == (4, 12, elf.symtab_index),
             f"{name}: expected ELF32 RELA linked to the symbol table")
        required = RELOCS[tag]
        seen = set()
        for off, info, addend in struct.iter_unpack("<IIi", elf.data(rel)):
            spec = required.get(off)
            if tag == "baae" and off == 0x1e:
                spec = (BRANCH, 0x1a)  # local loop branch may retain a relocation
            site = f"{name}+{off:#x}"
            need(spec is not None and off not in seen and (info & 0xff) == spec[0],
                 f"{site}: unexpected or duplicate relocation (type {info & 0xff})")
            seen.add(off)
            sym = elf.symbols[info >> 8]
            target = spec[1]
            if isinstance(target, str):
                need((sym.name, sym.section, addend) == (target, 0, 0),
                     f"{site}: wrong external relocation target; expected {target}")
            else:
                need(sym.section == idx and sym.value + addend == target,
                     f"{site}: wrong local relocation target; expected section+{target:#x}")
        need(set(required) <= seen, f"{name}: missing required relocations")


def sx(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


class Span(NamedTuple):
    vma: int
    code: bytes

    def word(self, off, width=4):
        need(0 <= off <= len(self.code) - width, "instruction outside span")
        return int.from_bytes(self.code[off:off + width], "little")

    def fixed(self, off, expected, width=2):
        got = self.word(off, width)
        need(got == expected,
             f"{self.vma+off:#010x}: got {got:#x}, expected {expected:#x}")

    def jal(self, off, rd, symbol, link=None):
        pc, word = self.vma + off, self.word(off)
        need((word & 0xfff) == ((rd << 7) | 0x6f),
             f"{pc:#010x}: expected 32-bit JAL to x{rd}")
        imm = ((word >> 31) << 20) | (word & 0xff000) | \
            (((word >> 20) & 1) << 11) | (((word >> 21) & 0x3ff) << 1)
        need(((pc + sx(imm, 21)) & 0xffffffff) == ABS[symbol],
             f"{pc:#010x}: JAL target is not {symbol}")
        if link is not None:
            need(rd == 1 and pc + 4 == link, f"{pc:#010x}: wrong actual link PC")

    def pair(self, off, reg, symbol, rs2=None):
        pc = self.vma + off
        hi, lo = self.word(off), self.word(off + 4)
        need((hi & 0xfff) == ((reg << 7) | 0x17), f"{pc:#010x}: wrong AUIPC")
        if rs2 is None:
            need((lo & 0xfffff) == ((reg << 15) | (reg << 7) | 0x13),
                 f"{pc+4:#010x}: wrong ADDI argument setup")
            imm12 = lo >> 20
        else:
            need((lo & 0x01fff07f) == ((rs2 << 20) | (reg << 15) | 0x2023),
                 f"{pc+4:#010x}: wrong SW source or address register")
            imm12 = ((lo >> 25) << 5) | ((lo >> 7) & 0x1f)
        addr = (pc + (sx(hi >> 12, 20) << 12) + sx(imm12, 12)) & 0xffffffff
        need(addr == ABS[symbol], f"{pc:#010x}: pair resolves to {addr:#010x}, not {symbol}")


def verify_linked(path):
    elf = Elf32(path, 2)  # ET_EXEC, not an object with pending relocations
    spans, indices, wanted_loads = {}, set(), []
    for tag, vma, length in SPANS:
        name = f".anchor.{tag}"
        idx, sec = elf.section(name)
        need(sec.addr == vma, f"{name}: VMA {sec.addr:#010x}, expected {vma:#010x}")
        need((sec.kind, sec.flags & 7, sec.size) == (1, 6, length),
             f"{name}: wrong file-backed RX span")
        sym = elf.symbol(f"w19_{tag}")
        need((sym.value, sym.size, sym.info, sym.section) == (vma, length, 0x12, idx),
             f"w19_{tag}: wrong ELF FUNC symbol, placement or size")
        spans[tag] = Span(sec.addr, elf.data(sec))
        indices.add(idx)
        wanted_loads.append((sec.offset, vma, vma, length, length, 5))
    need(elf.entry == SPANS[0][1], "wrong scratch ELF entry")
    need({i for i, s in enumerate(elf.sections) if s.size and (s.flags & 2)} == indices,
         "unexpected allocated sections")
    need(not any(s.kind in (4, 9) and s.size for s in elf.sections),
         "linked ELF still has relocations")
    need(sorted(p[1:7] for p in elf.phdrs if p[0] == 1) == sorted(wanted_loads),
         "PT_LOAD mappings do not match the two exact RX spans")
    for name, addr in ABS.items():
        sym = elf.symbol(name)
        need((sym.value, sym.section) == (addr, 0xfff1),  # SHN_ABS
             f"{name}: wrong resident address or not an absolute symbol")

    # Fixed instruction words derived from the reviewed listing, not ROM dumps.
    a, b = spans["b928"], spans["baae"]
    for off, word in (
        (0x00, 0x1141),  # c.addi sp,-16
        (0x02, 0x4505),  # c.li a0,1
        (0x04, 0xc606),  # c.swsp ra,12(sp)
        (0x0a, 0x87aa),  # c.mv a5,a0
        (0x0c, 0x40b2),  # c.lwsp ra,12(sp)
        (0x16, 0x85aa),  # c.mv a1,a0
        (0x20, 0x0141),  # c.addi sp,16
    ):
        a.fixed(off, word)
    a.jal(0x06, 1, GETTER, 0x8400b932)
    a.pair(0x0e, 14, DESC, rs2=15)
    a.pair(0x18, 10, FMT)
    a.jal(0x22, 0, DIAG)  # tail, no write to ra

    for off, word in (
        (0x00, 0x1141),  # c.addi sp,-16
        (0x02, 0x4565),  # c.li a0,0x19
        (0x04, 0xc606),  # c.swsp ra,12(sp)
        (0x12, 0x67a1),  # c.lui a5,0x8
        (0x14, 0x97aa),  # c.add a5,a0
        (0x1a, 0xc118),  # c.sw a4,0(a0)
        (0x1c, 0x0541),  # c.addi a0,16
        (0x22, 0x40b2),  # c.lwsp ra,12(sp)
        (0x24, 0x0141),  # c.addi sp,16
        (0x26, 0x8082),  # c.jr ra (inferred width of s3's ret)
    ):
        b.fixed(off, word)
    b.jal(0x06, 1, GETTER, 0x8400bab8)
    b.pair(0x0a, 15, BUF, rs2=10)
    b.fixed(0x16, 0x0fe00713, width=4)  # addi a4,zero,0xfe
    branch = b.word(0x1e)
    imm = ((branch >> 31) << 12) | (((branch >> 7) & 1) << 11) | \
        (((branch >> 25) & 0x3f) << 5) | (((branch >> 8) & 0xf) << 1)
    need((branch & 0x01fff07f) == ((10 << 20) | (15 << 15) | 0x1063)
         and 0x1e + sx(imm, 13) == 0x1a, "0x8400bacc: expected bne a5,a0,0x8400bac8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("object", metavar="anchors.o")
    parser.add_argument("linked", metavar="anchors.elf")
    args = parser.parse_args()
    try:
        verify_object(args.object)
        verify_linked(args.linked)
    except (OSError, ValueError, struct.error, IndexError) as e:
        parser.exit(1, f"reject: {e}\n")
    print("anchors: object relocations, linked spans, symbols and instructions verified")


if __name__ == "__main__":
    main()
