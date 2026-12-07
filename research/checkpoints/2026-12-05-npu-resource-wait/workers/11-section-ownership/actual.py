"""W31 section ownership check for the read-only offline host artifacts."""

import hashlib
import json
import os
from pathlib import Path
import struct

BASE = 0x84000000
W28 = "2026-12-05-npu-pool-setup"
W30 = "2026-12-05-npu-bootstrap-scalars"
# Independent geometry pins from the six actual PAIR.build.sections maps. The
# verifier still reads and uses every map; a rehashed subrange is not an owner.
OWNERS = {
    "2026-12-05-npu-id-return": {
        ".return_hook": (2214611882, 4), ".return_select": (2214956032, 24),
        ".return_text": (2214956056, 78),
    },
    "2026-12-05-npu-pool-init": {
        ".hook_regular": (2214612726, 4), ".hook_reset": (2214612546, 4),
        ".hook_small": (2214612690, 4), ".hook_zero": (2214612766, 4),
        ".pool_routes": (2214957056, 644), ".pool_text": (2214957700, 58),
    },
    "2026-12-05-npu-secondary-return": {
        ".put_hook": (2214612258, 4), ".put_select": (2214959104, 28),
        ".put_text": (2214959132, 56),
    },
    W28: {
        ".setup_builder": (0x84004E76, 212), ".setup_leaf": (2214612172, 66),
        ".setup_routes": (2214965248, 952), ".setup_text": (2214966200, 82),
    },
    "2026-12-05-npu-bootstrap-delivery": {
        ".cb_ba": (2214657708, 18), ".cb_band0": (2214657928, 20),
        ".cb_force": (2214657804, 20), ".cb_pkt": (2214657726, 18),
        ".cb_routes": (2214969344, 132), ".cb_text": (2214969476, 10),
        ".cb_txcheck": (2214656900, 48), ".cb_txpkt": (2214656814, 18),
    },
    W30: {
        ".sc_band0": (2214649024, 26), ".sc_force": (2214648526, 100),
        ".sc_routes": (2214971392, 216), ".sc_text": (2214971608, 28),
    },
}
BUILDER, BUILDER_SIZE = OWNERS[W28][".setup_builder"]
FIRST, RETRY, ROUTE = 0x84004F0A, 0x84004F16, 0x8405D000
ISLAND_SIZE = 2048
NATIVE = {FIRST: bytes.fromhex("1c4099e7"), RETRY: bytes.fromhex("1c40fddb")}
NEW = {
    ".rw_first": (FIRST, 4), ".rw_retry": (RETRY, 4),
    ".rw_route": (ROUTE, 44), ".rw_text": (ROUTE + 44, 10),
}
SYMBOLS = dict(zip(("w31_first", "w31_retry", "w31_wait_route", "w31_read_resident"), NEW.values()))
BUILDER_OLD = "5bb6c2b8af01dfcde80c8a78defdd7257f36e84035da6b9bd90512f84ff11ff2"
BUILDER_NEW = "3e77b1b20c9a933d9fe3ea51c9d29d804bfba559b14227309b977540dafac469"
PAIR_SHA = "9937b7f1b8f95bd9442a02f56d0ad4a6b842932286becdd5f0e9602cf8c602cf"
CODE_PINS = {
    "w30": "6104a1fd77b253980a0f69b3ebd1cf4bff7dd159bed9c5f4d88ad906bbfa9e0d",
    "w31": "49403bd9b23398b805f1df16989d86c2c2c69cbeb954b12dd0c7bfd953decb26",
    "shipping": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
}
ELF_PINS = {
    "candidate": "6f13e14ed72ec52b69c4064e1b70bd91894c70004d5f881b8e6c39a60eee1d7e",
    "canonical": "7adc3b90aed6eff119047814681d5ede1a786547a2187007fb138871c6830751",
    "independent": "b745f10da4d3b375bcb13aca6aee46ed9ee62f98bb9c62593a70ca4795fcbef9",
}
LOCK = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"
MANIFEST = "52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54"
DATA_PINS = {
    "w30": "8aff5c059d351f84f00898ae1a91ca369d396850f03b94aa5edd68929d8153c5",
    "w31": "d5f7344edb77f041c93f764a8b4309276ac999d6810c53cb170e3c39461f4692",
    "shipping": "0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf",
}
RX_ENTRY, RX_HOOK = 0x8405402C, 0x8400F5FE
RX = dict(entry=RX_ENTRY, first_fence=RX_ENTRY + 2, owner_store=RX_ENTRY + 6,
          second_fence=RX_ENTRY + 8, hook=RX_HOOK, body_bytes=16, slice_bytes=10)
RX_BODY = "5f200593e372f082263e328a1d887dcff8f03e2d115e1ba5671613473c08c685"
RX_SLICE = "56e806bca3937cdd1f809d482155ae322ea2a34fc96ba4824c19fe99538af37e"
COHORTS = {"parent": "w30", "child": "w31", "selected": "shipping"}


class VerificationError(ValueError):
    """Required evidence is missing or does not match the measured checkpoint."""


def _need(ok, message):
    if not ok:
        raise VerificationError(message)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _obj(value, label):
    _need(isinstance(value, dict), f"missing or invalid {label}")
    return value


def _fields(obj, label, **expected):
    obj = _obj(obj, label)
    for k, pin in expected.items():
        value = obj.get(k)
        _need(type(value) is type(pin) and value == pin, f"{label}.{k} mismatch")
    return obj


def _table(obj, keys, label):
    obj = _obj(obj, label)
    _need(obj.keys() == keys, f"{label} coverage mismatch")
    return obj


def _span(image, pc, size):
    _need(type(pc) is int and type(size) is int and size > 0
          and BASE <= pc and pc + size <= BASE + len(image),
          f"section range outside flat CODE: {pc!r}, {size!r}")
    return image[pc - BASE:pc - BASE + size]


def _build(pair, label):
    return _obj(_obj(pair, label).get("build"), f"{label}.build")


def _sections(build, extents, label):
    rows = _table(build.get("sections"), extents.keys(), f"{label}.build.sections")
    for name, (pc, size) in extents.items():
        _fields(rows[name], f"{label}.build.sections[{name}]", pc=pc, bytes=size)
    return rows


def _le(data):
    return int.from_bytes(data, "little")


def _signed(n, bits):
    return (n ^ (1 << (bits - 1))) - (1 << (bits - 1))


def _jal(pc, word):
    imm = ((word >> 31) << 20) | (word & 0xFF000)
    imm |= ((word >> 20) & 1) << 11 | ((word >> 21) & 0x3FF) << 1
    return (pc + _signed(imm, 21)) & 0xFFFFFFFF


def _builder(before, after):
    _need(len(before) == len(after) == BUILDER_SIZE, "W28 builder is not 212 bytes")
    changed = [i for i, (a, b) in enumerate(zip(before, after)) if a != b]
    wanted = [pc - BUILDER + i for pc in NATIVE for i in range(4)]
    _need(changed == wanted, "W28 builder differs outside the two exact four-byte ranges or lacks a changed byte")
    hooks = []
    for pc, native in NATIVE.items():
        off = pc - BUILDER
        _need(before[off:off + 4] == native, f"W28 native decision mismatch at {pc:#x}")
        word = _le(after[off:off + 4])
        _need((word & 0xFFF) == 0x06F and _jal(pc, word) == ROUTE,
              f"W31 hook at {pc:#x} is not JAL x0 to the W31 route")
        hooks.append(dict(pc=pc, offset=off, bytes=4, target=_jal(pc, word), link_register=0))
    old, new = _sha(before), _sha(after)
    _need((old, new) == (BUILDER_OLD, BUILDER_NEW), "W28 builder before/after SHA-256 mismatch")
    return dict(generation=W28, section=".setup_builder", pc=BUILDER, bytes=BUILDER_SIZE,
                before=old, after=new, sites=list(NATIVE), changed=len(changed),
                unchanged_outside=BUILDER_SIZE - len(changed)), hooks


def _prior_sections(w30, w31, pairs, cohorts):
    _table(pairs, OWNERS.keys(), "ancestor PAIRs")
    pins = [_table(cohorts[r].get("prior_sections"), OWNERS.keys(), f"ORDERING {r} prior_sections")
            for r in ("parent", "child")]
    _table(cohorts["selected"].get("prior_sections"), set(), "ORDERING shipping prior_sections")
    preserved = {}
    for owner, extents in OWNERS.items():
        rows = _sections(_build(pairs[owner], owner), extents, owner)
        parent_pins, child_pins = [_table(p[owner], extents.keys(), f"ORDERING {r} {owner}")
                                  for p, r in zip(pins, ("parent", "child"))]
        preserved[owner] = {}
        for name, row in rows.items():
            pc, size = row["pc"], row["bytes"]
            before, after = _span(w30, pc, size), _span(w31, pc, size)
            label = f"{owner}/{name}"
            if (owner, name) == (W28, ".setup_builder"):
                superseded, hooks = _builder(before, after)
            else:
                edits = [(FIRST, 4), (RETRY, 4), (ROUTE, ISLAND_SIZE)]
                _need(not any(pc < s + n and s < pc + size for s, n in edits),
                      f"W31 edit overlaps a retained owner: {label}")
                _need(before == after, f"W31 changed retained section: {label}")
                preserved[owner][name] = dict(pc=pc, bytes=size, sha256=_sha(before))
            _need(_sha(before) == row.get("sha256") == parent_pins[name],
                  f"ancestor PAIR / ORDERING parent digest mismatch: {label}")
            _need(_sha(after) == child_pins[name], f"ORDERING child digest mismatch: {label}")
    return preserved, superseded, hooks


def _outside_edits(w30, w31):
    _need(_span(w30, ROUTE, ISLAND_SIZE) == bytes(ISLAND_SIZE), "W30 W31 reservation is not zero")
    end, ranges, changed = 0, [], 0
    for pc, size in sorted(NEW.values()):
        start = pc - BASE
        _need(w30[end:start] == w31[end:start], f"CODE changed outside W31 sections before {pc:#x}")
        if end < start:
            ranges.append(dict(pc=BASE + end, bytes=start - end))
        changed += sum(a != b for a, b in zip(_span(w30, pc, size), _span(w31, pc, size)))
        end = start + size
    _need(w30[end:] == w31[end:], "CODE changed after W31 sections (including the island tail)")
    ranges.append(dict(pc=BASE + end, bytes=len(w30) - end))
    _need(changed == 54, "W31 whole-CODE differing-byte count mismatch")
    return ranges, changed


def _elf_sections(blob, names, label):
    """Read named file-backed ELF32 little-endian RISC-V sections without tools."""
    header = struct.Struct("<16sHHIIIIIHHHHHH")
    section = struct.Struct("<10I")
    _need(len(blob) >= header.size and blob[:7] == b"\x7fELF\x01\x01\x01", f"invalid {label} ELF ident")
    _, _, machine, version, _, _, shoff, _, ehsize, _, _, entsize, count, stridx = header.unpack_from(blob)
    _need(machine == 243 and version == 1 and ehsize == header.size and entsize == section.size
          and 0 < stridx < count and ehsize <= shoff <= len(blob) - count * entsize,
          f"invalid {label} ELF section table")
    headers = [section.unpack_from(blob, shoff + i * entsize) for i in range(count)]
    _, kind, _, _, off, size, *_ = headers[stridx]
    _need(kind == 3 and size > 0 and off + size <= len(blob), f"invalid {label} ELF names")
    labels = blob[off:off + size]
    wanted = {name.encode("ascii"): name for name in names}
    found = {}
    for idx, kind, _, pc, off, size, *_ in headers:
        end = labels.find(b"\0", idx)
        _need(end >= 0, f"invalid {label} ELF section name")
        name = wanted.get(labels[idx:end])
        if name is not None:
            _need(name not in found and kind == 1 and size > 0 and off + size <= len(blob),
                  f"invalid or duplicate {label} ELF section {name}")
            found[name] = (pc, blob[off:off + size])
    return _table(found, names, f"{label} ELF sections")


def _source_elf(elfs, source, build, w30, w31):
    elf_digests = {role: _sha(blob) for role, blob in elfs.items()}
    for role, pin in ELF_PINS.items():
        _need(elf_digests.get(role) == pin, f"{role} ELF file SHA-256 mismatch")
    _fields(source, "SOURCE", physical=False, pair=PAIR_SHA, candidate_elf=ELF_PINS["candidate"],
            reference_elf=ELF_PINS["canonical"], independent_elf=ELF_PINS["independent"])
    _fields(build, "W31 PAIR.build", elf=ELF_PINS["candidate"], reference_elf=ELF_PINS["canonical"])
    rows = _sections(build, NEW, "W31")
    symbols = _table(build.get("symbols"), SYMBOLS.keys(), "W31 PAIR.build.symbols")
    for name, (pc, size) in SYMBOLS.items():
        _fields(symbols[name], f"W31 symbol {name}", pc=pc, bytes=size)
    candidate = _elf_sections(elfs["candidate"], NEW.keys(), "candidate")
    for name, row in rows.items():
        pc, data = candidate[name]
        _need(pc == row["pc"] and len(data) == row["bytes"], f"candidate ELF extent mismatch: {name}")
        _need(data == _span(w31, pc, len(data)) and _sha(data) == row.get("sha256"),
              f"candidate ELF / flat CODE / PAIR body mismatch: {name}")
    fragments = _table(source.get("fragments"), {"first", "retry"}, "SOURCE.fragments")
    original_names = {".rw_first", ".rw_retry"}
    originals = [_elf_sections(elfs[r], original_names, r) for r in ("canonical", "independent")]
    for which in ("first", "retry"):
        name = f".rw_{which}"
        pc, size = NEW[name]
        native = _span(w30, pc, size)
        _need(all(original[name][1] == native for original in originals),
              f"original ELF bodies do not both match W30: {name}")
        _fields(fragments[which], f"SOURCE.fragments.{which}", pc=pc, bytes=size,
                original=_sha(native), candidate=_sha(candidate[name][1]), zero=0x84004F0E, nonzero=0x84004F1A)
    delay = _fields(source.get("delay"), "SOURCE.delay", pc=0x84004F12, link=RETRY,
                    target=0x8400420A, argument=100)
    _need(_span(w30, delay["pc"], 4) == _span(w31, delay["pc"], 4), "native delay changed")
    return elf_digests


def _rx(image, role):
    body = _span(image, RX_ENTRY, 16)
    _need(_sha(body) == RX_BODY, f"{role} RX 16-byte body digest mismatch")
    _need(_sha(body[2:12]) == RX_SLICE, f"{role} RX ordered slice digest mismatch")
    lead = _le(body[:2])
    _need(lead != 0 and lead & 3 != 3 and not (lead & 3 == 1 and lead >> 13 in (1, 5, 6, 7))
          and lead & 0xF07F not in (0x8002, 0x9002), f"{role} RX non-fall-through entry")
    for off in (2, 8):
        word = _le(body[off:off + 4])
        fm, pred, succ = word >> 28, (word >> 24) & 15, (word >> 20) & 15
        _need(word & 0xFFFFF == 0x0F and pred and succ and (fm == 0 or (fm, pred, succ) == (8, 3, 3)),
              f"{role} RX fence mismatch at offset {off}")
    _need(_le(body[6:8]) & 0xE003 in (0xC000, 0xC002), f"{role} RX owner store mismatch")
    pc, tail, half = RX_ENTRY + 12, _le(body[12:]), _le(body[12:14])
    ret = dict(pc=pc, bytes=4)
    if tail & 0xFFF == 0x06F:
        target = _jal(pc, tail)
        _span(image, target, 2)
        _need(not RX_ENTRY <= target < RX_ENTRY + 16 and target != RX_HOOK, f"{role} RX return loops back")
        ret["target"] = target
    elif tail in (0x00008067, 0x00028067):
        ret["register"] = (tail >> 15) & 31
    else:
        reg = (half >> 7) & 31
        _need(half & 0xF07F == 0x8002 and reg in (1, 5), f"{role} RX return instruction mismatch")
        ret.update(bytes=2, register=reg)
    hook = _span(image, RX_HOOK, 4)
    word = _le(hook)
    if word & 0x7F == 0x6F:
        target, link = _jal(RX_HOOK, word), (word >> 7) & 31
    else:
        hook = _span(image, RX_HOOK, 8)
        jalr, tmp = _le(hook[4:]), (word >> 7) & 31
        _need(word & 0x7F == 0x17 and tmp != 0 and jalr & 0x707F == 0x67
              and (jalr >> 15) & 31 == tmp, f"{role} RX hook is not a direct transfer")
        target = (RX_HOOK + _signed(word & 0xFFFFF000, 32) + _signed(jalr >> 20, 12)) & 0xFFFFFFFE
        link = (jalr >> 7) & 31
    _need(target == RX_ENTRY and link in (0, 1, 5), f"{role} RX hook target/link mismatch")
    report = dict(RX, body_sha256=_sha(body), slice_sha256=_sha(body[2:12]))
    report.update({"return": ret, "hook": dict(pc=RX_HOOK, bytes=len(hook), target=target, link_register=link)})
    return report, body + hook


def _loader_ordering(pair, w30_pair, digests, cohorts):
    # PAIR.loader's 'parent' row is the shipping comparator, not the W31
    # build parent. ORDERING's 'parent' is W30 and uses W30 PAIR's candidate row.
    w31_loader = _fields(pair.get("loader"), "W31 PAIR.loader", production_selected=False)
    w30_loader = _fields(w30_pair.get("loader"), "W30 PAIR.loader", production_selected=False)
    w31_rows = _obj(w31_loader.get("rows"), "W31 loader rows")
    w30_rows = _obj(w30_loader.get("rows"), "W30 loader rows")
    observed = {}
    for role, rows, name, copied in (
            ("w30", w30_rows, "candidate", digests["w30"]),
            ("w31", w31_rows, "candidate", digests["w31"]),
            ("repeat", w31_rows, "repeated", digests["repeat"]),
            ("shipping", w31_rows, "parent", digests["shipping"])):
        built = "w31" if role == "repeat" else role
        observed[role] = _fields(rows.get(name), f"{role} loader row {name}",
                                 code=digests[built], data=DATA_PINS[built], copied=copied,
                                 checked_pair=True, exposed=True, published=True, copies=2,
                                 requests=2, io_reads=19, io_writes=14, module_pins=1, random_calls=1, result=0)
    _need(observed["repeat"] == observed["w31"], "candidate and repeated loader rows differ")
    for role, image in COHORTS.items():
        runtime = observed[image].get("runtime_data")
        _need(isinstance(runtime, str) and len(runtime) == 64
              and all(c in "0123456789abcdef" for c in runtime), f"{image} loader runtime-data digest invalid")
        _fields(cohorts[role], f"ORDERING.cohorts.{role}", code=digests[image],
                ordered_body=RX_BODY, ordered_slice=RX_SLICE, runtime_data=runtime)
    return dict(candidate_copied_sha256=observed["w31"]["copied"],
                repeat_copied_sha256=observed["repeat"]["copied"], repeat_input="W31_REPEAT_CODE")


def _verify(*, images, elfs, pair, pair_file_sha, ordering, source, owners, production):
    for role, image in images.items():
        _need(isinstance(image, bytes) and 0 < len(image) <= (1 << 32) - BASE, f"invalid {role} CODE bytes")
    w30, w31 = images["w30"], images["w31"]
    _need(len(w30) == len(w31), "W31 CODE size differs from W30")
    _fields(pair, "W31 PAIR", physical=False, production_selected=False)
    build = _build(pair, "W31 PAIR")
    _fields(ordering, "ORDERING", physical=False, pair=PAIR_SHA, **RX)
    cohorts = _table(ordering.get("cohorts"), COHORTS.keys(), "ORDERING.cohorts")
    for role in COHORTS:
        _obj(cohorts[role], f"ORDERING.cohorts.{role}")
    preserved, superseded, hooks = _prior_sections(w30, w31, owners, cohorts)
    for label, book in (("PAIR.build", build), ("ORDERING", ordering), ("SOURCE", source)):
        record = _table(book.get("superseded"), superseded.keys(), f"{label}.superseded")
        _fields(record, f"{label}.superseded", **superseded)
    unchanged, changed = _outside_edits(w30, w31)
    _need(images["repeat"] == w31, "W31_REPEAT_CODE bytes differ from W31 child CODE")
    rx, rx_bytes = {}, {}
    for role, image in images.items():
        rx[role], rx_bytes[role] = _rx(image, role)
    _need(all(value == rx_bytes["w31"] for value in rx_bytes.values()), "RX body or hook bytes differ between images")
    elf_digests = _source_elf(elfs, source, build, w30, w31)
    digests = {role: _sha(image) for role, image in images.items()}
    for role, pin in CODE_PINS.items():
        _need(digests[role] == pin, f"{role} whole CODE SHA-256 mismatch")
    _need(pair_file_sha == PAIR_SHA, "raw W31 PAIR.json SHA-256 mismatch")
    _fields(build, "W31 PAIR.build", code=digests["w31"], parent_code=digests["w30"],
            data=DATA_PINS["w31"], parent_data=DATA_PINS["w30"], source_lock=LOCK,
            manifest=MANIFEST, different_code_bytes=changed)
    _fields(_build(owners[W30], W30), "W30 PAIR.build", code=digests["w30"],
            data=DATA_PINS["w30"], source_lock=LOCK, manifest=MANIFEST)
    prod = _fields(production, "W30 PRODUCTION", physical=False, production_selected=False,
                   lock=LOCK, components=23, linked_tests=25,
                   raw={"CODE.bin": digests["shipping"], "DATA.bin": DATA_PINS["shipping"], "manifest.json": MANIFEST})
    loader = _loader_ordering(pair, owners[W30], digests, cohorts)
    intact = sum(map(len, preserved.values()))
    sup_report = dict(superseded, before_w30_sha256=superseded["before"], after_w31_sha256=superseded["after"],
                      retained_bytes=superseded["unchanged_outside"], spans=hooks)
    return dict(code_sha256=digests, pair_sha256=pair_file_sha, elf_sha256=elf_digests,
                owner_count=len(preserved), earlier_section_count=intact + 1, intact_earlier_section_count=intact,
                preserved_sections=preserved, w28_setup_builder_supersession=sup_report,
                w31_sections=build["sections"], different_code_bytes=changed, unchanged_code_ranges=unchanged,
                w31_island=dict(pc=ROUTE, bytes=ISLAND_SIZE), rx=rx, loader=loader,
                production=dict(components=prod["components"], linked_tests=prod["linked_tests"],
                                shipping_code_sha256=digests["shipping"]), physical=False, production_selected=False)


def _env(name):
    value = os.environ.get(name)
    _need(bool(value), f"missing {name}")
    return Path(value)


def _read(path):
    try:
        return path.read_bytes()
    except OSError as exc:
        raise VerificationError(f"cannot read required file {path}: {exc.strerror}") from exc


def _json(blob, label):
    def unique(items):
        obj = {}
        for key, value in items:
            _need(key not in obj, f"duplicate JSON key in {label}: {key}")
            obj[key] = value
        return obj

    def invalid(token):
        raise VerificationError(f"invalid JSON constant in {label}: {token}")

    try:
        return _obj(json.loads(blob, object_pairs_hook=unique, parse_constant=invalid), label)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise VerificationError(f"invalid JSON in {label}: {exc}") from exc


def _receipt(path):
    return _json(_read(path), str(path))


def _load():
    here, parent_here = _env("W31_HERE").absolute(), _env("W30_HERE")
    paths = {role: _env(name) for role, name in (
        ("w30", "W31_PARENT_CODE"), ("w31", "W31_CHILD_CODE"),
        ("shipping", "W31_SHIPPING_CODE"), ("repeat", "W31_REPEAT_CODE"))}
    images = {role: _read(p) for role, p in paths.items()}
    try:
        _need(not any(paths["repeat"].samefile(paths[role]) for role in CODE_PINS),
              "W31_REPEAT_CODE must be a separate file, not an alias of another CODE input")
    except OSError as exc:
        raise VerificationError(f"cannot identify separate W31_REPEAT_CODE: {exc.strerror}") from exc
    elfs = {role: _read(_env(name)) for role, name in (
        ("candidate", "W31_ELF"), ("canonical", "W31_STOCK_ELF"), ("independent", "W31_REFERENCE_ELF"))}
    raw_pair = _read(here / "PAIR.json")
    return dict(images=images, elfs=elfs, pair=_json(raw_pair, "W31 PAIR.json"), pair_file_sha=_sha(raw_pair),
                ordering=_receipt(here / "ORDERING.json"), source=_receipt(here / "SOURCE.json"),
                owners={name: _receipt(here.parent / name / "PAIR.json") for name in OWNERS},
                production=_receipt(parent_here / "PRODUCTION.json"))


def check():
    """Return the actual static results as JSON-compatible data; fail on missing inputs."""
    return _verify(**_load())


if __name__ == "__main__":
    try:
        print(json.dumps(check(), indent=2, sort_keys=True, allow_nan=False))
    except VerificationError as exc:
        raise SystemExit(f"actual: {exc}") from exc
