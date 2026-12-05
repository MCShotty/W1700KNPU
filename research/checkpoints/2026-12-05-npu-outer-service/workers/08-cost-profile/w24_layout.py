"""Checkpoint extents and normal-path layout helpers for rx_profile.

These are guest *code* addresses, not device mappings. No images or symbols
are discovered automatically and no code is built, changed, or loaded.
"""
from collections.abc import Iterable

from rx_profile import OUTER, Layout, ProfileError, Region


# s2: native public scope, ordinary pop scope, and original outer pop call site.
PUBLIC_RX, PARENT_RX_END = 0x84009DA4, 0x84009FC8
POP, POP_END, PARENT_POP_CALL = 0x84004C16, 0x84004CCC, 0x84009E74

# s3: full W23 composition, not the legacy f1ea/f1b4 helpers in s2.
C_FORWARD, C_FORWARD_END = 0x84057400, 0x84057602
C_PUBLISH, C_PUBLISH_END = 0x84057200, 0x84057230
BAND_RECORD, BAND_RECORD_END = 0x8400F386, 0x8400F3E4
BAND_SPECIAL, BAND_SPECIAL_END = 0x8400F508, 0x8400F510

# W24 design origin. No size, trampoline opcode, or loop site is assumed.
W24_SOURCE = 0x84058800


def _bounded(role, start, end, code):
    region = Region(role, start, code)
    if region.end != end:
        raise ProfileError(f"{role} at {start:#x} needs exactly {end - start} code bytes")
    return region


def linked_helpers(*, pop: bytes, forward: bytes, publish: bytes,
                   record: bytes | None = None, special: bytes | None = None) -> tuple[Region, ...]:
    """Exact checkpoint helper slices; reuse the tuple for both layouts if unchanged.

    Supply optional stationary slices if they are in scope. Omitting one does
    not elide its instructions: a trace that reaches it will be out of scope.
    """
    return tuple(_bounded(role, start, end, code) for role, start, end, code in (
        ("pop", POP, POP_END, pop),
        ("forward", C_FORWARD, C_FORWARD_END, forward),
        ("publish", C_PUBLISH, C_PUBLISH_END, publish),
        ("record", BAND_RECORD, BAND_RECORD_END, record),
        ("special", BAND_SPECIAL, BAND_SPECIAL_END, special),
    ) if code is not None or role in ("pop", "forward", "publish"))


def w23_full_layout(outer: bytes, helpers: Iterable[Region]) -> Layout:
    """W23 full parent: original outer extent, C-linked forward and publisher."""
    return Layout(PUBLIC_RX, (_bounded(OUTER, PUBLIC_RX, PARENT_RX_END, outer), *helpers),
                  iteration_pcs=(PARENT_POP_CALL,))


def w24_normal_layout(public_stub: bytes, source: bytes, helpers: Iterable[Region], *,
                      iteration_pcs: Iterable[int], extra_outer: Iterable[Region] = ()) -> Layout:
    """W24 normal path, with exact entry/stub and C body sizes supplied by the caller.

    extra_outer may contain disjoint executable fragments of the normal path,
    e.g. a dispatcher continuation. Do not supply the legacy fallback extent.
    """
    extra_outer = tuple(extra_outer)
    if any(r.role != OUTER for r in extra_outer):
        raise ProfileError("dispatcher fragments must belong to outer")
    return Layout(PUBLIC_RX, (Region(OUTER, PUBLIC_RX, public_stub),
                              Region(OUTER, W24_SOURCE, source), *extra_outer, *helpers),
                  iteration_pcs=iteration_pcs, required_pcs=(W24_SOURCE,))


def elf_function(elf, symbol: str, role: str, *, expected_pc: int | None = None) -> Region:
    """Get a sized STT_FUNC from an open pyelftools ELFFile (linked RV32 ET_EXEC).

    Use st_size, not the entire section or an inferred free-space extent. No
    relocations are applied. Stripped/unsized/ambiguous symbols are unsupported.
    The module itself does not import pyelftools or open files.
    """
    if (elf.elfclass, elf.little_endian, elf["e_machine"], elf["e_type"]) != (
            32, True, "EM_RISCV", "ET_EXEC"):
        raise ProfileError("expected a linked little-endian RV32 executable")
    symtab = elf.get_section_by_name(".symtab")
    matches = symtab.get_symbol_by_name(symbol) if symtab is not None else None
    functions = [s for s in matches or () if s["st_info"]["type"] == "STT_FUNC"
                 and isinstance(s["st_shndx"], int) and s["st_shndx"] > 0]
    if len(functions) != 1:
        raise ProfileError(f"expected one defined function symbol {symbol!r}")
    sym, = functions
    pc, size = sym["st_value"], sym["st_size"]
    if expected_pc is not None and pc != expected_pc:
        raise ProfileError(f"{symbol!r} is at {pc:#x}, not {expected_pc:#x}")
    section = elf.get_section(sym["st_shndx"])
    if (section is None or section["sh_type"] == "SHT_NOBITS"
            or section["sh_flags"] & 6 != 6):  # SHF_ALLOC | SHF_EXECINSTR
        raise ProfileError(f"{symbol!r} is not backed by an executable section")
    offset = pc - section["sh_addr"]
    if not (size > 0 and 0 <= offset and offset + size <= section["sh_size"]):
        raise ProfileError(f"invalid symbol extent for {symbol!r}")
    code = section.data()[offset:offset + size]
    if len(code) != size:
        raise ProfileError(f"truncated symbol bytes for {symbol!r}")
    return Region(role, pc, code)
