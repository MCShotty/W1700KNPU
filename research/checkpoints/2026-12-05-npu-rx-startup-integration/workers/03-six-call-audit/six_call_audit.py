"""Offline verifier for the *final* experimental W18 -> RX startup composition.

The only admitted release is the five-section final PAIR.json. No firmware I/O,
loader simulation, compiler, target access, or production selection interface.
"""
from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
import json
from struct import Struct, unpack_from
from typing import Optional


class VerificationError(ValueError):
    """Evidence is inconsistent or outside the supported static contract."""


@dataclass(frozen=True)
class RawView:
    code: bytes
    data: bytes  # on-disk/raw DATA, not loader runtime memory


@dataclass(frozen=True)
class LoaderView:
    code: bytes
    runtime_data: bytes


@dataclass(frozen=True)
class Inputs:
    parent: RawView  # W18, called 'prior' in startup_pair.views()
    child: RawView   # final RX startup
    elf: bytes      # final startup.elf, not W18's ELF
    selected_manifest: bytes
    receipt: bytes  # verbatim final PAIR.json
    loader_views: Optional[Mapping] = None  # selected/prior/startup, all or none
    previous_receipt: Optional[bytes] = None  # verbatim W18 PAIR.json if available
    bindings: Optional[object] = None  # optional actual build.calls (list or JSON bytes)


_TOP = 1 << 32
_MASK = _TOP - 1
_BASE, _CODE_SIZE, _DATA_SIZE = 0x84000000, 1099244, 25728
_DIGEST_LO, _DIGEST_HI = 25664, 25696
_PREFIX, _SETUP, _PREFIX_END = 0x84055600, 0x84055610, 0x840556C2
_LEAF, _LEAF_END = 0x84055800, 0x84055A18
_NEW, _NEW_END, _LIMIT = 0x84055B00, 0x84055DB8, 0x84056000
_HOOK, _GATE, _GATE_ENTRY = 0x8400E336, 0x8400E37A, 0x84047000
_GETTER, _STATS_SITE = 0x84005200, 0x8400A39A

# s3, s8, s11-s13. Half-open extents. The two native sections are linked
# evidence for unchanged code, NOT new raw writes or occupied-space exemptions.
_LAYOUT = {
    ".checked_base": (0x8400B928, 38),
    ".checked_slots": (0x8400BAAE, 40),
    ".cold_leaf": (_LEAF, 536),
    ".cold_prefix": (_PREFIX, 194),
    ".rx_startup": (_NEW, 696),
}
_ANCHORS = (("w19_b928", 0x8400B92E, 0x8400B932),
            ("w19_baae", 0x8400BAB4, 0x8400BAB8))
# name -> (native entry, section, actual ELF function start, byte extent)
_ROLES = {
    "w19_b928": (0x8400B928, ".checked_base", 0x8400B928, 38),
    "w19_baae": (0x8400BAAE, ".checked_slots", 0x8400BAAE, 40),
    "w19_id_ring_init": (0x8400A3BC, ".rx_startup", 0x84055B00, 70),
    "w19_rx_setup_9fc8": (0x84009FC8, ".rx_startup", 0x84055B46, 416),
    "w19_ring_lookup": (0x8400FAB2, ".rx_startup", 0x84055CE6, 108),
    "w19_memfill": (0x840103AA, ".rx_startup", 0x84055D52, 102),
}
_LEAF_FUNCTIONS = {
    "w18_l2_init": (_LEAF, 56),
    "w18_tables_init": (0x84055838, 230),
    "w18_aux_init": (0x8405591E, 250),
}
# (section, AUIPC PC, w19 role, link register); site and end are not supplied
# by a caller. Two identical native targets occur at different lookup sites.
_CALLS = (
    (".cold_prefix", 0x8405563E, "w19_ring_lookup", 1),
    (".cold_prefix", 0x84055672, "w19_ring_lookup", 1),
    (".cold_prefix", 0x8405569E, "w19_id_ring_init", 1),
    (".cold_prefix", 0x840556AE, "w19_rx_setup_9fc8", 1),
    (".cold_leaf", 0x84055830, "w19_memfill", 0),
    (".cold_leaf", 0x840558D2, "w19_b928", 1),
    (".cold_leaf", 0x840558FA, "w19_baae", 1),
)
_PREFIX_KEEP = {_PREFIX + off: dest for off, dest in (
    (0x1E, _LEAF), (0x2E, 0x84055838), (0x62, 0x840048F4),
    (0x96, 0x840048F4), (0xA6, 0x8405591E),
)}
_INHERITED_OVERLAYS = (
    (2214936636, 2214936944), (2214937088, 2214937446),
    (2214937600, 2214939254), (2214939392, 2214940288), (2214941184, 2214941644),
)


@dataclass(frozen=True)
class _Pins:
    parent_code: str
    parent_data: str
    parent_prefix: str
    parent_leaf: str
    manifest: str
    child_code: str
    child_data: str
    elf: str
    sections: tuple  # in _LAYOUT order
    selected_code: str
    selected_data: str  # receipt's selected raw DATA identity, not a raw diff input
    selected_runtime: str
    prior_runtime: str
    startup_runtime: str


# s3's candidate is the W18 predecessor; s8 loader.rows.parent is selected,
# NOT W18. s6 pins the exact selected manifest, s10 gives the CODE mapping.
_FINAL = _Pins(
    parent_code="27be42175bf845f0580f2897176a6b0712eed65ff91200ee1f42e5ec44ee701c",
    parent_data="3ce199e557fa135875b30ac5b0ad180ca5313b06dfbb0b09d3aa6f02e66cc6f2",
    parent_prefix="434bf743069212b2499030b4cd9d9ef8473f6d18dd9e8f2fcdea6cfa7690e4c2",
    parent_leaf="7a9bdb2a9357d237e769688c475a81fa7e1ab5538962a3f481eebdfea050974a",
    manifest="52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54",
    child_code="9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e",
    child_data="8544957cbfb079b4e904a2dcfe7344cdf7f99b9fee62f0e817751752bf21adce",
    elf="6a511447a4e549637dd60d74647c7d9067020f0e723692ca7b5902b8aa2a7e4a",
    sections=("b10dc830c76c42ec025c39d6cae8bae00190ec569ec04f0bc57f1973c24f5896",
              "04f08b9c2e841f1d73896264b4123ad0db80af5721f3658cca606a3719af7b75",
              "2c1944ff35e1cb949e14d652d8eae8ef7b6bed2450cb367eb705739da3396df7",
              "a04b1e6f8211b78859ec3c7c73b939deb8f1764bd9714b688c8f40d69b7866b3",
              "6ca652acf669a449bc662c125581f0944d63ce10df0ab4c44abd0da0240a2b62"),
    selected_code="3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    selected_data="0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf",
    selected_runtime="63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6",
    prior_runtime="ed315171418a8772860cd7d8008d70d8ed8dad32a707b2e8c710da14e0aa67cd",
    startup_runtime="0c631a0e0fd7e348c67438cb6a9b48904cd559f4615eec1a6087321bced062d8",
)
_PREVIOUS = "e2f3f9a36d2329b7d907d366920a648b57908ee8e7b4dfe66fda4f2106298d9c"
_PREVIOUS_ELF = "afd260e8960bd2658d98737f66ceb1fde1d8c67996dc305bd17c46576c6b729b"
_LOCK = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"


def _declared_calls():
    return [dict(section=sec, auipc=pc, jalr=pc + 4, symbol=nm, link=link,
                 old=_ROLES[nm][0], new=_ROLES[nm][2]) for sec, pc, nm, link in _CALLS]


def _ok_row(code, raw_data, runtime_data):
    return dict(checked_pair=True, code=code, copied=code, copies=2, data=raw_data,
                exposed=True, io_reads=19, io_writes=14, module_pins=1,
                published=True, random_calls=1, requests=2, result=0, runtime_data=runtime_data)


def _bad_row():
    return dict(checked_pair=False, copies=0, exposed=False, io_reads=0, io_writes=0,
                module_pins=0, published=False, random_calls=0, requests=2, result=-22)


def _receipt_blob(p):
    # Reconstruct the reviewed s8 receipt preimage, using the exact canonical
    # writer at s11:201. This pins the *whole* real receipt without trusting a
    # digest or permission list supplied by its sender. Not a receipt generator
    # on the public interface. The named source hashes are evidence, not builds.
    sources = {
        "bootstrap_anchors": (
            "cc65ff3b2f4b6ddf42925077b20688635a301ac74d22de2bb4f65ca8cbfd5eec",
            "f8fc5947bc6e4096596c72687655fea8e2b6a30e40e47623978421f51853f857",
            "7a2bd1ab851c4576803bb2417e140e680fcd46a80056467a228d50182e3edf10"),
        "id_ring": (
            "74e60f3aafd6a7e8550c7547236b28e4bdf75ceb316f5a84deb6ef1d8939c7dc",
            "222b10f36afb2086bed0a1080ab8a5c3e49572002a30243e5178d288eff397cd",
            "222b10f36afb2086bed0a1080ab8a5c3e49572002a30243e5178d288eff397cd"),
        "memfill": (
            "79a0f3ae1b4ed29241c396d7668f78bfe9b38871e83eb3cc16c6c85115066ef5",
            "47242fe3c1aa3f37382a6267192518c9b57b522c485d5f829d420987ed2f6ac1",
            "47242fe3c1aa3f37382a6267192518c9b57b522c485d5f829d420987ed2f6ac1"),
        "ring_lookup": (
            "6bc5e16f039f6515c482f33f441d07d83ca9a270b120ecb365198b8de8e3eb8b",
            "488d4d99e951dab608dd8b9a3d03c75e428059174c1f4d02d20b620436666253",
            "488d4d99e951dab608dd8b9a3d03c75e428059174c1f4d02d20b620436666253"),
        "rx_setup": (
            "651a5061bf83ce7fd6d28b7d5e814ce543c1b5c5bd43b3735d0e2559f4f6eec7",
            "c3d17f87fb27b17d8f85339ccc592aa23b460f8c5faac4187824ba2d5b58c19a",
            "5ade513f7946e5729ab20cf87ede2c34c4fe582ddd110d52553626cf8f1112f8"),
    }
    build = dict(
        anchor_c_reference_only=True,
        anchor_source="db25c6aba8835488a982acf1a10c8a3c4285567e964700db323c986bae29fb89",
        calls=_declared_calls(), code=p.child_code, elf=p.elf,
        io_header="b297ef737aeb53c83734025f7cdc6040136c0da41dcce9969c3ce64c48cf099c",
        linker="77d971eaf45c131aab87e0a6ede83af7964ac466e3c59ba178b135ce4198f5fd",
        parent_code=p.parent_code, parent_data=p.parent_data, parent_elf=_PREVIOUS_ELF,
        production_lock=_LOCK, raw_data=p.child_data,
        redigested_refusals=["gate-call", "outside-body", "original-allocator", "old-stats-route",
                             "changed-bridge", "misdirect-first-call", "anchor-getter-call", "anchor-return-site"],
        sections={s: dict(bytes=size, sha256=h) for (s, (_, size)), h in zip(_LAYOUT.items(), p.sections)},
        symbols={name: dict(bytes=size, pc=pc) for name, (_, _, pc, size) in _ROLES.items()},
        source={name: dict(header=h, implementation=i, proposal=r) for name, (h, i, r) in sources.items()},
    )
    candidate = _ok_row(p.child_code, p.child_data, p.startup_runtime)
    selected = _ok_row(p.selected_code, p.selected_data, p.selected_runtime)

    def bad(code, data):
        return dict(_bad_row(), code=code, data=data,
                    copied="f24e24803551a1a495ea0bb275f65ec3e816228309294920b00025d98e0a6279",
                    runtime_data="ca9861ac7e74993aa383813f229e545c71bfb289d7a21ed317d57fba59add033")

    rows = {"candidate": candidate, "repeated": candidate, "parent": selected,
            "corrupt-data-payload": bad(p.child_code, "54a50953e4c0aa207b3607cd036eabd3cac5f662cfcb4280940357270be71ef8"),
            "mixed-code": bad(p.child_code, p.selected_data), "mixed-data": bad(p.selected_code, p.child_data)}
    loader = dict(binary="eb9044d145371fdc39b5e1d04ae9044a5052d50441028453b2453f66ec832878",
                  kernel_source="44a71bbe0bbcc6cd5fbb2c412ef746f53a5475a95b8ab789060045ec425b6f66",
                  production_selected=False, rows=rows)
    receipt = dict(build=build, loader=loader, physical=False, production_selected=False,
                   previous=_PREVIOUS,
                   wrong_parent={"new-code-prior-data": _bad_row(), "prior-code-new-data": _bad_row()})
    return (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode("ascii")


FINAL_RECEIPT_SHA256 = sha256(_receipt_blob(_FINAL)).hexdigest()


def _need(ok, message):
    if not ok:
        raise VerificationError(message)


def _pin(blob, expected, label, size=None):
    _need(type(blob) is bytes, f"{label}: expected immutable bytes")
    _need(size is None or len(blob) == size, f"{label}: wrong length")
    _need(type(expected) is str and len(expected) == 64 and
          all(c in "0123456789abcdef" for c in expected), f"{label}: invalid SHA-256 pin")
    actual = sha256(blob).digest()
    _need(actual.hex() == expected, f"{label}: SHA-256 mismatch")
    return actual


def _json(blob, label):
    def unique(items):
        obj = {}
        for key, value in items:
            _need(key not in obj, f"{label}: duplicate JSON key {key!r}")
            obj[key] = value
        return obj

    def bad_constant(_):
        raise VerificationError(f"{label}: non-JSON constant")

    try:
        return json.loads(blob.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_constant)
    except VerificationError:
        raise
    except (ValueError, RecursionError) as exc:
        raise VerificationError(f"{label}: invalid JSON") from exc


def _check_declarations(rows, expected):
    _need(type(rows) is list and len(rows) == len(expected), "call declarations: wrong inventory size")
    for row, want in zip(rows, expected):
        _need(type(row) is dict and row.keys() == want.keys() and
              all(type(row[k]) is type(v) and row[k] == v for k, v in want.items()),
              f"call declarations: mismatch at {want['auipc']:#x}")


def _slice(blob, start, size, label):
    _need(0 <= start <= len(blob) and 0 <= size <= len(blob) - start, f"{label}: span out of bounds")
    return blob[start:start + size]


def _at(code, lo, hi):
    return _slice(code, lo - _BASE, hi - lo, f"CODE at {lo:#010x}")


def _same(a, b, lo, hi, origin, label):
    if a[lo:hi] != b[lo:hi]:
        first = next(i for i in range(lo, hi) if a[i] != b[i])
        raise VerificationError(f"{label}: unexpected byte delta at {origin + first:#x}")


def _no_overlap(spans, label):
    ordered = sorted(spans)
    _need(all(a[1] <= b[0] for a, b in zip(ordered, ordered[1:])), f"{label}: overlapping spans")


def _reservations(blob):
    obj = _json(blob, "selected manifest")
    _need(type(obj) is dict and type(obj.get("memory_layout")) is dict, "manifest: no memory_layout")
    count = 0
    for rows in (obj.get("sections"), obj["memory_layout"].get("occupied")):
        _need(type(rows) is list, "manifest: missing reservation list")
        for row in rows:
            _need(type(row) is dict, "manifest: invalid reservation row")
            lo, hi = row.get("start"), row.get("end")
            _need(type(lo) is type(hi) is int and 0 <= lo <= hi <= _TOP,
                  "manifest: invalid reservation interval")
            _need(not (lo < hi and lo < _NEW_END and _NEW < hi),
                  f"new section overlaps manifest [{lo:#x}, {hi:#x})")
            count += 1
    return count


@dataclass(frozen=True)
class _Region:
    name: str
    lo: int
    hi: int


@dataclass(frozen=True)
class _Section:
    index: int
    name: str
    kind: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    entsize: int


@dataclass(frozen=True)
class _Symbol:
    name: str
    addr: int
    size: int
    kind: int
    index: int


_EH = Struct("<16sHHIIIIIHHHHHH")
_SH = Struct("<10I")
_SYM = Struct("<IIIBBH")


def _elf(blob):
    """Parse the bounded section/symbol view used by the composer, not PT_LOAD."""
    ident, typ, machine, version, entry, phoff, shoff, flags, ehsize, phsize, phnum, shsize, shnum, shstr = (
        _EH.unpack(_slice(blob, 0, _EH.size, "ELF header")))
    _need(ident[:7] == b"\x7fELF\x01\x01\x01" and (typ, machine, version, entry) == (2, 243, 1, _PREFIX)
          and flags & ~1 == 0 and ehsize == _EH.size,
          "ELF: expected little-endian RV32 soft-float ET_EXEC with W17 entry")
    _need(shsize == _SH.size and 0 < shstr < shnum < 0xFF00, "ELF: unsupported section table")
    sht = _slice(blob, shoff, shsize * shnum, "ELF section table")
    used = [(0, ehsize), (shoff, shoff + len(sht))]
    if phnum:
        _need(phnum < 0xFFFF and phsize == 32, "ELF: unsupported program header table")
        _slice(blob, phoff, phsize * phnum, "ELF program header table")
        used.append((phoff, phoff + phsize * phnum))
    rows = list(_SH.iter_unpack(sht))
    _need(not any(rows[0]), "ELF: invalid null section")

    def strings(i):
        _need(0 < i < shnum and rows[i][1] == 3 and rows[i][2] == 0,
              "ELF: invalid string table reference")
        off, sz = rows[i][4:6]
        tab = _slice(blob, off, sz, "ELF string table")
        _need(tab[:1] == tab[-1:] == b"\0", "ELF: invalid string table")
        return tab

    def name(tab, off):
        _need(0 <= off < len(tab), "ELF: invalid name offset")
        end = tab.index(0, off)
        try:
            return tab[off:end].decode("ascii")
        except UnicodeDecodeError as exc:
            raise VerificationError("ELF: non-ASCII name") from exc

    names = strings(shstr)
    sections = []
    for i, (nm, kind, fl, addr, off, sz, link, _, align, entsize) in enumerate(rows[1:], 1):
        nm = name(names, nm)
        _need(not align or (align & (align - 1) == 0 and addr % align == 0), f"ELF {nm}: invalid alignment")
        _need(kind not in (4, 6, 9, 11, 19) or not sz, f"ELF {nm}: relocations/dynamic table unsupported")
        if sz and kind != 8:  # SHT_NOBITS has no file-backed contents.
            _slice(blob, off, sz, f"ELF {nm}")
            used.append((off, off + sz))
        sections.append(_Section(i, nm, kind, fl, addr, off, sz, link, entsize))
    _no_overlap(used, "ELF file ranges")
    alloc = [s for s in sections if s.size and s.flags & 2]
    _need(len(alloc) == len(_LAYOUT) and {s.name for s in alloc} == _LAYOUT.keys() and
          all(s.kind == 1 and s.flags == 6 for s in alloc),
          "ELF: expected the five final nonempty AX PROGBITS sections")
    spans = {s.name: s for s in alloc}
    _need(all((s.addr, s.size) == _LAYOUT[s.name] for s in alloc) and _NEW_END <= _LIMIT,
          "ELF: bad final section placement/size")
    _no_overlap([(s.addr, s.addr + s.size) for s in alloc], "ELF allocated VMAs")

    symtabs = [s for s in sections if s.kind == 2]
    _need(len(symtabs) == 1, "ELF: expected one static symbol table")
    symtab, = symtabs
    _need(symtab.entsize == _SYM.size and symtab.size >= _SYM.size and not symtab.size % _SYM.size,
          "ELF: malformed symbol table")
    tab = strings(symtab.link)
    symrows = _SYM.iter_unpack(_slice(blob, symtab.offset, symtab.size, "ELF symbols"))
    _need(not any(next(symrows)), "ELF: invalid null symbol")
    syms = []
    for nm, va, size, info, _, idx in symrows:
        _need(idx < shnum or idx in (0xFFF1, 0xFFF2), "ELF: unsupported symbol index")
        syms.append(_Symbol(name(tab, nm), va, size, info & 15, idx))
    return spans, syms


def _functions(section, syms, expected):
    result = {}
    for nm, (pc, size) in expected.items():
        matches = [s for s in syms if s.name == nm]
        _need(len(matches) == 1, f"ELF: missing/ambiguous symbol {nm}")
        s, = matches
        _need((s.kind, s.index, s.addr, s.size) == (2, section.index, pc, size) and
              not (pc % 2 or size % 2) and section.addr <= pc < pc + size <= section.addr + section.size,
              f"ELF: invalid function extent for {nm}")
        result[nm] = _Region(nm, pc, pc + size)
    _no_overlap([(r.lo, r.hi) for r in result.values()], "ELF function extents")
    extents = {r.lo: r.hi - r.lo for r in result.values()}
    for s in syms:
        if s.index == section.index and s.kind == 2:
            _need(s.addr in extents and s.size in (0, extents.get(s.addr)),
                  f"ELF: undeclared function body/entry {s.name}")
    _need(sum(extents.values()) == section.size, f"ELF: function extents do not cover {section.name}")
    return result


def _sx(n, bits):
    sign = 1 << (bits - 1)
    return (n ^ sign) - sign


@dataclass(frozen=True)
class _Insn:
    size: int
    form: str = "ordinary"
    imm: int = 0
    rd: int = 0
    rs1: int = 0


def _decode(buf, off, pc):
    """Decode a transfer or advance an RV32IMAC parcel at an instruction head."""
    _need(0 <= off and off + 2 <= len(buf), f"truncated instruction at {pc:#x}")
    h, = unpack_from("<H", buf, off)
    if h & 3 != 3:
        q, f, r = h & 3, h >> 13, (h >> 7) & 31
        if q == 1 and f in (1, 5):  # C.JAL (RV32) / C.J
            d = (((h >> 12) & 1) << 11 | ((h >> 11) & 1) << 4 |
                 ((h >> 9) & 3) << 8 | ((h >> 8) & 1) << 10 | ((h >> 7) & 1) << 6 |
                 ((h >> 6) & 1) << 7 | ((h >> 3) & 7) << 1 | ((h >> 2) & 1) << 5)
            return _Insn(2, "c.jal" if f == 1 else "c.j", _sx(d, 12), int(f == 1))
        if q == 1 and f in (6, 7):  # C.BEQZ / C.BNEZ
            d = (((h >> 12) & 1) << 8 | ((h >> 10) & 3) << 3 | ((h >> 5) & 3) << 6 |
                 ((h >> 3) & 3) << 1 | ((h >> 2) & 1) << 5)
            return _Insn(2, "c.beqz" if f == 6 else "c.bnez", _sx(d, 9))
        if q == 2 and f == 4 and h & 0x7C == 0:
            link = (h >> 12) & 1
            if r:
                return _Insn(2, "c.jalr" if link else "c.jr", 0, link, r)
            _need(link, f"reserved C.JR at {pc:#x}")
            return _Insn(2, "system")  # C.EBREAK
        return _Insn(2, "system" if not h else "ordinary")
    _need(h & 31 != 31 and off + 4 <= len(buf), f"unsupported/truncated instruction at {pc:#x}")
    w, = unpack_from("<I", buf, off)
    op, rd, f, rs = w & 127, (w >> 7) & 31, (w >> 12) & 7, (w >> 15) & 31
    if op == 0x17:
        return _Insn(4, "auipc", _sx(w >> 12, 20) << 12, rd)
    if op == 0x67:
        _need(f == 0, f"invalid JALR funct3 at {pc:#x}")
        return _Insn(4, "jalr", _sx(w >> 20, 12), rd, rs)
    if op == 0x6F:
        d = (w >> 31) << 20 | ((w >> 12) & 255) << 12 | ((w >> 20) & 1) << 11 | ((w >> 21) & 1023) << 1
        return _Insn(4, "jal", _sx(d, 21), rd)
    if op == 0x63:
        _need(f in (0, 1, 4, 5, 6, 7), f"invalid branch funct3 at {pc:#x}")
        d = (w >> 31) << 12 | ((w >> 7) & 1) << 11 | ((w >> 25) & 63) << 5 | ((w >> 8) & 15) << 1
        return _Insn(4, "branch", _sx(d, 13))
    if op == 0x73 and f == 0:
        return _Insn(4, "system")
    if op == 0x0F and f == 0:
        return _Insn(4, "fence")
    _need(op in (0x03, 0x0F, 0x13, 0x23, 0x2F, 0x33, 0x37, 0x73), f"unsupported RV32 opcode at {pc:#x}")
    return _Insn(4)


@dataclass(frozen=True)
class _Edge:
    site: int  # AUIPC head for a pair, transfer head otherwise
    pc: int
    end: int
    form: str
    kind: str
    rd: int
    rs1: int
    target: Optional[int] = None
    premask: Optional[int] = None
    reason: Optional[str] = None


def _edge(pc, insn, prior):
    end = pc + insn.size
    kind = "call" if insn.rd else "jump"
    f = insn.form
    if f in ("jal", "c.jal", "c.j", "branch", "c.beqz", "c.bnez"):
        if f in ("branch", "c.beqz", "c.bnez"):
            kind = "branch"
        return _Edge(pc, pc, end, f, kind, insn.rd, 0, (pc + insn.imm) & _MASK)
    if f in ("jalr", "c.jalr", "c.jr"):
        if prior is not None and prior.form == "auipc" and prior.rd == insn.rs1 != 0:
            head = pc - prior.size
            raw = (head + prior.imm + insn.imm) & _MASK
            return _Edge(head, pc, end, "auipc/" + f, kind, insn.rd, insn.rs1, raw & ~1, raw)
        if not insn.rd and insn.rs1 == 1 and insn.imm == 0:
            return _Edge(pc, pc, end, f, "return", 0, 1)
        return _Edge(pc, pc, end, f, "indirect-" + kind, insn.rd, insn.rs1, reason="register target")
    if f == "system":
        return _Edge(pc, pc, end, f, "system", 0, 0, reason="trap/system transfer not modeled")
    return None


@dataclass
class _Scan:
    insns: dict
    owner: dict
    edges: dict  # transfer PC -> edge
    sites: dict  # window start -> edge
    reachable: set


def _scan(code, regions, symbol_entries):
    insns, owner, edges = {}, {}, {}
    for r in regions:
        buf = _at(code, r.lo, r.hi)
        prior = None
        pc = r.lo
        while pc < r.hi:
            i = _decode(buf, pc - r.lo, pc)
            insns[pc], owner[pc] = i, r
            e = _edge(pc, i, prior)
            if e is not None:
                edges[pc] = e
            prior = i
            pc += i.size
    roots = {r.lo for r in regions}
    _need(symbol_entries <= insns.keys(), "ELF function entry is not an instruction boundary")
    potential = roots | symbol_entries | {e.target for e in edges.values() if e.target is not None}
    for pc, e in edges.items():
        if e.site != pc and pc in potential:
            # A decoded entry can bypass the AUIPC. Indirect incoming edges
            # from outside the scan also cannot be ruled out by this analysis.
            edges[pc] = _Edge(e.site, pc, e.end, e.form, "indirect-" + e.kind, e.rd, e.rs1,
                              reason="alternate decoded entry to pair's second instruction")
        t = edges[pc].target
        if t is not None and (_PREFIX <= t < _LIMIT or
                              any(lo <= t < lo + n for lo, n in (_LAYOUT[".checked_base"], _LAYOUT[".checked_slots"]))):
            _need(t in insns, f"transfer at {pc:#x} targets no code boundary at {t:#x}")
    # Local syntactic reachability (both conditional arms and possible returns
    # from calls). Not a proof of execution or of a unique dynamic incoming edge.
    reached, stack = set(), list(roots)
    while stack:
        pc = stack.pop()
        if pc in reached:
            continue
        reached.add(pc)
        r, e = owner[pc], edges.get(pc)
        if e is not None and owner.get(e.target) == r:
            stack.append(e.target)
        nxt = pc + insns[pc].size
        if owner.get(nxt) == r and (e is None or e.kind in ("branch", "call", "indirect-call")):
            stack.append(nxt)
    return _Scan(insns, owner, edges, {e.site: e for e in edges.values()}, reached)


def _proved(scan, site):
    e = scan.sites.get(site)
    _need(e is not None and e.target is not None,
          f"{site:#x}: not a proved transfer" + (f" ({e.reason})" if e is not None and e.reason else ""))
    _need(site in scan.reachable and e.pc in scan.reachable, f"{site:#x}: transfer not locally reachable")
    _need(e.premask is None or e.premask == e.target, f"{site:#x}: odd pre-mask JALR target")
    return e


def _pair_shape(e, prefix, link):
    _need(e.form == "auipc/jalr" and e.pc == e.site + 4 and e.end == e.site + 8 and
          e.rd == link and e.rs1 != 0 and (not prefix or e.rs1 == 1),
          f"{e.site:#x}: wrong AUIPC/JALR shape or link")


def _fixed_jal(code, pc, target, rd=None):
    i = _decode(_at(code, pc, pc + 4), 0, pc)
    _need(i.form == "jal" and ((pc + i.imm) & _MASK) == target and (rd is None or rd == i.rd),
          f"{pc:#x}: wrong inherited JAL")
    return dict(pc=pc, target=target, rd=i.rd)


def _inventory(scan):
    return [dict(site=e.site, transfer_pc=e.pc, end=e.end, owner=scan.owner[e.pc].name,
                 form=e.form, kind=e.kind, rd=e.rd, rs1=e.rs1, target=e.target,
                 pre_mask_target=e.premask, locally_reachable=e.pc in scan.reachable,
                 status=("odd pre-mask; not admitted" if e.premask not in (None, e.target) else
                         "static-target" if e.target is not None else
                         "return-shape" if e.kind == "return" else "unresolved"), reason=e.reason)
            for e in scan.edges.values()]


def _compare_code(a, b, windows):
    _no_overlap(windows, "CODE edit windows")
    cursor, unchanged = _BASE, []
    for lo, hi in sorted(windows) + [(_BASE + len(a), _BASE + len(a))]:
        _same(a, b, cursor - _BASE, lo - _BASE, _BASE, "CODE outside five edit windows/new section")
        if cursor < lo:
            unchanged.append((cursor, lo))
        cursor = hi
    return unchanged


def _loader_views(views, p):
    if views is None:
        return None
    pins = {"selected": (p.selected_code, p.selected_runtime), "prior": (p.parent_code, p.prior_runtime),
            "startup": (p.child_code, p.startup_runtime)}
    _need(isinstance(views, Mapping) and views.keys() == pins.keys(),
          "loader views: supply exactly selected, prior and startup")
    result = {}
    for name, (ch, dh) in pins.items():
        view = views[name]
        if isinstance(view, LoaderView):
            view = (view.code, view.runtime_data)
        _need(type(view) is tuple and len(view) == 2, f"{name}: expected (copied CODE, runtime DATA)")
        _pin(view[0], ch, f"{name} copied CODE", _CODE_SIZE)
        _pin(view[1], dh, f"{name} runtime DATA", _DATA_SIZE)
        result[name] = dict(code_sha256=ch, runtime_data_sha256=dh)
    return result


def verify(inputs: Inputs, *, receipt_sha256=None):
    """Verify the named raw pair, with optional complete loader-view identities.

    Returns a report with decoded targets and comparison envelopes, not target
    bytes. Raises VerificationError on unsupported/inconsistent evidence. The
    optional external receipt pin must agree with the built-in final receipt.
    """
    return _verify(inputs, _FINAL, receipt_sha256=receipt_sha256)


def verify_final(*, parent_code, parent_raw_data, child_code, child_raw_data, elf,
                 selected_manifest, receipt, loader_views=None, previous_receipt=None,
                 bindings=None, receipt_sha256=None):
    """Bytes-oriented coordinator API; loader_views can be startup_pair.views()."""
    return verify(Inputs(parent=RawView(parent_code, parent_raw_data),
                         child=RawView(child_code, child_raw_data), elf=elf,
                         selected_manifest=selected_manifest, receipt=receipt,
                         loader_views=loader_views, previous_receipt=previous_receipt,
                         bindings=bindings), receipt_sha256=receipt_sha256)


def _verify(inp, p, *, receipt_sha256=None):
    # Private pin argument for structural mutation tests with re-digested
    # synthetic inputs. The public entry points never accept alternate pins.
    _need(isinstance(inp, Inputs) and isinstance(inp.parent, RawView) and isinstance(inp.child, RawView),
          "expected Inputs with parent and child RawView")
    pin = FINAL_RECEIPT_SHA256 if p is _FINAL else sha256(_receipt_blob(p)).hexdigest()
    _pin(inp.receipt, pin, "final PAIR receipt")
    if receipt_sha256 is not None:
        _pin(inp.receipt, receipt_sha256, "external final receipt pin")
    receipt = _json(inp.receipt, "final PAIR receipt")
    if inp.previous_receipt is not None:
        _pin(inp.previous_receipt, _PREVIOUS, "previous W18 receipt")
    _check_declarations(receipt["build"]["calls"], _declared_calls())
    if inp.bindings is not None:
        rows = _json(inp.bindings, "bindings") if type(inp.bindings) is bytes else inp.bindings
        _check_declarations(rows, _declared_calls())

    a, b = inp.parent.code, inp.child.code
    pd, cd = inp.parent.data, inp.child.data
    pa = _pin(a, p.parent_code, "W18 CODE", _CODE_SIZE)
    cb = _pin(b, p.child_code, "final CODE", _CODE_SIZE)
    _pin(pd, p.parent_data, "W18 raw DATA", _DATA_SIZE)
    _pin(cd, p.child_data, "final raw DATA", _DATA_SIZE)
    _pin(inp.elf, p.elf, "final ELF")
    _pin(inp.selected_manifest, p.manifest, "selected manifest")
    _need(pd[_DIGEST_LO:_DIGEST_HI] == pa, "W18 raw DATA: wrong embedded CODE digest")
    _need(cd[_DIGEST_LO:_DIGEST_HI] == cb, "final raw DATA: wrong embedded CODE digest")
    _same(pd, cd, 0, _DIGEST_LO, 0, "raw DATA outside CODE digest")
    _same(pd, cd, _DIGEST_HI, _DATA_SIZE, 0, "raw DATA outside CODE digest")
    _pin(_at(a, _PREFIX, _PREFIX_END), p.parent_prefix, "W18 prefix section / VA mapping")
    _pin(_at(a, _LEAF, _LEAF_END), p.parent_leaf, "W18 leaf section / VA mapping")
    _need(not any(_at(a, _NEW, _NEW_END)), "parent new-section reservation is not raw zero")
    nres = _reservations(inp.selected_manifest)

    hook = _fixed_jal(a, _HOOK, _PREFIX, 0)
    gate = _fixed_jal(a, _GATE, _GATE_ENTRY)
    _fixed_jal(b, _HOOK, _PREFIX, 0)
    _fixed_jal(b, _GATE, _GATE_ENTRY, gate["rd"])
    sections, syms = _elf(inp.elf)
    linked = {}
    for name, h in zip(_LAYOUT, p.sections):
        sec = sections[name]
        end = sec.addr + sec.size
        frag = inp.elf[sec.offset:sec.offset + sec.size]
        _need(_at(b, sec.addr, end) == frag, f"ELF/raw child section mismatch: {name}")
        if name in (".checked_base", ".checked_slots"):
            _need(_at(a, sec.addr, end) == frag, f"full native anchor changed: {name}")
        _pin(frag, h, f"ELF section {name}")
        linked[name] = dict(start=sec.addr, end=end, bytes=sec.size, sha256=h)

    leaf_fun = _functions(sections[".cold_leaf"], syms, _LEAF_FUNCTIONS)
    roles = {}
    for name in (".rx_startup", ".checked_base", ".checked_slots"):
        roles.update(_functions(sections[name], syms, {nm: (pc, size) for nm, (_, sec, pc, size) in _ROLES.items()
                                                     if sec == name}))
    high_fun = {r for r in roles.values() if _NEW <= r.lo < _NEW_END}
    inherited = [_Region("w17_bridge", _PREFIX, _SETUP), _Region("w17_setup", _SETUP, _PREFIX_END),
                 *leaf_fun.values(), *(r for r in roles.values() if r not in high_fun)]
    child_regions = inherited + sorted(high_fun, key=lambda r: r.lo)
    for s in syms:
        if s.index in {sec.index for sec in sections.values()} and (s.name == "$d" or s.name.startswith("$d.")):
            _need(not any(r.lo <= s.addr < r.hi for r in child_regions), "ELF: data island in code region")
    extra_roots = {s.addr for s in syms if s.index == sections[".cold_prefix"].index and s.kind == 2}
    old_scan, new_scan = _scan(a, inherited, extra_roots), _scan(b, child_regions, extra_roots)

    anchors = []
    for symbol, pc, ra in _ANCHORS:
        r = roles[symbol]
        for scan in (old_scan, new_scan):
            e = _proved(scan, pc)
            _need(e.form == "jal" and e.rd == 1 and e.target == _GETTER and e.end == ra and
                  scan.owner.get(pc) == scan.owner.get(ra) == r,
                  f"{symbol}: wrong genuine getter JAL/return site")
        anchors.append(dict(symbol=symbol, start=r.lo, end=r.hi, pc=pc, target=_GETTER, rd=1, return_pc=ra))

    windows = [(_NEW, _NEW_END)]
    observed, changed, stationary = [], [], []
    for sec, site, name, link in _CALLS:
        prev, curr = _proved(old_scan, site), _proved(new_scan, site)
        for e in (prev, curr):
            _pair_shape(e, sec == ".cold_prefix", link)
        _need(prev.rs1 == curr.rs1, f"{site:#x}: pair base register changed")
        native, _, dest, _ = _ROLES[name]
        _need(prev.target == native and curr.target == dest == roles[name].lo,
              f"{site:#x}: wrong old/new binding target")
        row = dict(section=sec, auipc=site, jalr=curr.pc, symbol=name, link=link, old=prev.target, new=curr.target)
        observed.append(row)
        record = dict(row, site=site, transfer_pc=curr.pc, end=curr.end, form=curr.form, kind=curr.kind,
                      base_register=curr.rs1, owner=new_scan.owner[curr.pc].name,
                      old_target=prev.target, new_target=curr.target)
        if native == dest:  # fixed roles, never decided by receipt-supplied targets
            _need(_at(a, site, prev.end) == _at(b, site, curr.end), f"{site:#x}: stationary call bytes changed")
            stationary.append(record)
        else:
            windows.append((site, curr.end))
            changed.append(record)
    _check_declarations(receipt["build"]["calls"], observed)
    for site, target in _PREFIX_KEEP.items():
        for scan in (old_scan, new_scan):
            e = _proved(scan, site)
            _pair_shape(e, True, 1)
            _need(e.target == target, f"{site:#x}: retained prefix target changed")
    unchanged = _compare_code(a, b, windows)

    outgoing = {e.site: e.target for e in new_scan.edges.values()
                if e.target is not None and e.premask in (None, e.target) and
                new_scan.owner[e.pc] in high_fun and e.site in new_scan.reachable and e.pc in new_scan.reachable and
                (e.rd or new_scan.owner.get(e.target) != new_scan.owner[e.pc])}
    views = _loader_views(inp.loader_views, p)
    return dict(verdict="final experimental static composition verified", receipt_sha256=pin,
                previous_receipt_sha256=_PREVIOUS if inp.previous_receipt is not None else None,
                code_base=_BASE, sections=linked, new_section=(_NEW, _NEW_END),
                input_sha256=dict(parent_code=p.parent_code, parent_raw_data=p.parent_data,
                                  child_code=p.child_code, child_raw_data=p.child_data,
                                  elf=p.elf, selected_manifest=p.manifest),
                new_functions=[dict(symbol=n, native=v[0], start=v[2], end=v[2] + v[3])
                               for n, v in _ROLES.items() if v[1] == ".rx_startup"],
                call_bindings=observed, relocations=changed, stationary_calls=stationary, checked_anchors=anchors,
                allowed_code_windows=sorted(windows), unchanged_code_ranges=unchanged,
                reservations_checked=nres, inherited_overlay_ranges=_INHERITED_OVERLAYS,
                reservation_gaps=[(_PREFIX_END, _LEAF), (_LEAF_END, _NEW), (_NEW_END, _LIMIT)],
                original_body_comparison_envelope=(_BASE, _PREFIX),
                inherited_rx_fences="protected by whole original CODE envelope; exact native fence PCs not asserted",
                original_selected_route_sites=dict(allocator_entry=_GETTER, stats_site=_STATS_SITE),
                linked_rx_fence_pcs=[pc for pc, i in new_scan.insns.items() if i.form == "fence" and
                                     new_scan.owner[pc].name == "w19_rx_setup_9fc8"],
                hook=hook, gate=gate, raw_data_code_digest_offsets=(_DIGEST_LO, _DIGEST_HI),
                proved_outgoing=outgoing, parent_transfers=_inventory(old_scan), child_transfers=_inventory(new_scan),
                indirect_targets="not resolved", loader_views=views,
                runtime="memory identity only" if views is not None else "not assessed",
                receipt_production_selected=False, physical=False, promotion="not performed")
