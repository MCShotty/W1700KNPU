"""Build the unmodified proposal and make an isolated RV32 caller; no image patching."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import os
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = 0x84000000
VMA = 0x85280000
CALLER = 0x46510000
U32 = 0xffffffff
PARENT_SHA = "e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54"
LINKER = "/linker/ld.lld"
HEADER = Path("/shared/w19.h")
CFLAGS = ("--target=riscv32-unknown-elf", "-march=rv32imac", "-mabi=ilp32",
          "-std=c11", "-Os", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
          "-fno-pic", "-fno-pie", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
          "-mno-relax", "-msmall-data-limit=0", "-ffunction-sections", "-fdata-sections",
          "-Wall", "-Wextra", "-Werror", "-I/shared")
LDFLAGS = ("-m", "elf32lriscv", "--no-relax", "--no-undefined", "--fatal-warnings")
SCRIPT = """ENTRY(w23_rx_service)
PHDRS { service PT_LOAD FLAGS(5); }
SECTIONS {
  . = 0x85280000;
  .text : { KEEP(*(@ENTRY_SECTION@)) *(.text .text.*) } :service
  .rodata : { *(.rodata .rodata.* .srodata .srodata.*) } :service
}
"""


class Failure(RuntimeError):
    pass


def need(ok, message):
    if not ok:
        raise Failure(message)


def digest(data):
    return sha256(data).hexdigest()


def pages(n):
    return (n + 0xfff) & ~0xfff


def load_parent(path=None):
    path = path if path is not None else os.environ.get("W23_PARENT")
    need(path, "W23_PARENT must point to the full local W22 CODE")
    image = Path(path).read_bytes()
    need(digest(image) == PARENT_SHA, "W23_PARENT whole-file SHA-256 mismatch")
    need(BASE + len(image) >= 0x8400f528 and BASE + pages(len(image)) <= VMA,
         "Pinned image does not fit the experiment's address layout")
    return image


def command(*args):
    proc = subprocess.run(args, capture_output=True, text=True)
    need(proc.returncode == 0, f"{args[0]} failed ({proc.returncode}): {proc.stderr}")
    return proc.stdout


@dataclass(frozen=True)
class Native:
    # One immutable PT_LOAD; only .text may execute, and no guest code is relocated in Unicorn.
    load: bytes
    text: bytes
    facts: dict


def entry_section(obj):
    with obj.open("rb") as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name(".symtab")
        syms = table.get_symbol_by_name("w23_rx_service") if table is not None else None
        need(syms and len(syms) == 1 and isinstance(syms[0]["st_shndx"], int),
             "Object has no unique defined w23_rx_service")
        section = elf.get_section(syms[0]["st_shndx"])
        need(section["sh_flags"] & 4 and re.fullmatch(r"\.[A-Za-z0-9_.$-]+", section.name),
             "Unexpected entry input section")
        return section.name


def build_native():
    clang = os.environ.get("W23_CLANG", "clang")
    need(HEADER.is_file() and not (HERE / "w19.h").exists(), "Use the supplied /shared/w19.h")
    need(Path(LINKER).is_file(), "Missing /linker/ld.lld")
    with tempfile.TemporaryDirectory(prefix="w23-native-") as tmp:
        obj, elf_path, ld = (Path(tmp) / n for n in ("routine.o", "service.elf", "service.ld"))
        command(clang, *CFLAGS, "-c", str(HERE / "routine.c"), "-o", str(obj))
        input_section = entry_section(obj)
        ld.write_text(SCRIPT.replace("@ENTRY_SECTION@", input_section), encoding="ascii")
        command(LINKER, *LDFLAGS, "-T", str(ld), "-o", str(elf_path), str(obj))
        with elf_path.open("rb") as f:
            elf = ELFFile(f)
            need(elf.elfclass == 32 and elf.little_endian and elf["e_machine"] == "EM_RISCV"
                 and elf["e_type"] == "ET_EXEC" and elf["e_entry"] == VMA and not (elf["e_flags"] & 0x0e),
                 "Not the intended RV32 ILP32 ELF")
            sections = [s for s in elf.iter_sections() if s["sh_size"]]
            need(all((s["sh_flags"] & 2) == 0 or s.name in (".text", ".rodata")
                     for s in sections), "Unexpected allocated section in the standalone proposal")
            need(not any(s["sh_type"] in ("SHT_REL", "SHT_RELA", "SHT_DYNAMIC") for s in sections),
                 "Standalone ELF must require no loader relocation")
            loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
            need(len(loads) == 1, "Expected one immutable load segment")
            seg = loads[0]
            need(seg["p_vaddr"] == seg["p_paddr"] == VMA and seg["p_flags"] == 5
                 and 0 < seg["p_filesz"] == seg["p_memsz"] <= 0x10000, "Unexpected load segment")
            text = elf.get_section_by_name(".text")
            syms = elf.get_section_by_name(".symtab")
            entry = syms.get_symbol_by_name("w23_rx_service") if syms is not None else None
            need(text is not None and text["sh_addr"] == VMA and entry and len(entry) == 1 and
                 entry[0]["st_value"] == VMA and entry[0]["st_info"]["type"] == "STT_FUNC" and
                 0 < entry[0]["st_size"] <= text["sh_size"], "Entry is not compiled w23_rx_service")
            load, instructions = seg.data(), text.data()
            need(load.startswith(instructions), ".text does not match the loaded segment")
            function_bytes = entry[0]["st_size"]
        facts = dict(vma=hex(VMA), function_bytes=function_bytes, text_bytes=len(instructions),
                     input_section=input_section, text_sha256=digest(instructions),
                     elf_sha256=digest(elf_path.read_bytes()),
                     sources={p.name: digest(p.read_bytes()) for p in
                              (HERE / "routine.c", HERE / "routine.h", HEADER, ld)},
                     clang=command(clang, "--version").splitlines()[0],
                     lld=command(LINKER, "--version").splitlines()[0],
                     compile_flags=CFLAGS, link_flags=LDFLAGS)
        return Native(load, instructions, facts)


def caller_bytes(entry):
    """LUI t0; JALR ra, lower(t0); EBREAK (continuation marker, not executed)."""
    hi = (entry + 0x800) & 0xfffff000
    lo = (entry - hi) & 0xfff
    return struct.pack("<III", hi | (5 << 7) | 0x37,
                       (lo << 20) | (5 << 15) | (1 << 7) | 0x67, 0x00100073)


def signed(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


@dataclass(frozen=True)
class Transfer:
    pc: int
    target: int
    rd: int
    fallthrough: int
    ret: bool = False


def transfer(pc, insn, size, reg):
    """Decode the executed control instruction with its *pre*-instruction registers."""
    if size == 4 and insn & 0x7f == 0x6f:  # JAL
        imm = ((insn >> 31) << 20) | (((insn >> 12) & 255) << 12) | \
              (((insn >> 20) & 1) << 11) | (((insn >> 21) & 1023) << 1)
        return Transfer(pc, (pc + signed(imm, 21)) & U32, (insn >> 7) & 31, pc + 4)
    if size == 4 and insn & 0x707f == 0x67:  # JALR, including ret
        rd, rs, imm = (insn >> 7) & 31, (insn >> 15) & 31, signed(insn >> 20, 12)
        return Transfer(pc, (reg(rs) + imm) & 0xfffffffe, rd, pc + 4,
                        rd == 0 and rs == 1 and imm == 0)
    if size == 2 and insn & 0xe003 in (0x2001, 0xa001):  # RV32 C.JAL / C.J
        imm = (((insn >> 12) & 1) << 11) | (((insn >> 8) & 1) << 10) | \
              (((insn >> 9) & 3) << 8) | (((insn >> 6) & 1) << 7) | \
              (((insn >> 7) & 1) << 6) | (((insn >> 2) & 1) << 5) | \
              (((insn >> 11) & 1) << 4) | (((insn >> 3) & 7) << 1)
        return Transfer(pc, (pc + signed(imm, 12)) & U32, int((insn & 0xe003) == 0x2001), pc + 2)
    if size == 2 and insn & 0xe003 == 0x8002 and insn & 0x7c == 0:  # C.JR / C.JALR
        rs, rd = (insn >> 7) & 31, (insn >> 12) & 1
        if rs:
            return Transfer(pc, reg(rs) & 0xfffffffe, rd, pc + 2, rd == 0 and rs == 1)
    return None
