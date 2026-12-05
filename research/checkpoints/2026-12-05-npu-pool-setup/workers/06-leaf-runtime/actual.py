"""Read-only qualification of the measured W28 standalone descriptor receipts.

The bytes used to check SRAM hashes come from the fixture seed and recorded
stores, not from leaf_runtime's replay fixtures. Decode the pinned local code
independently to corroborate the measured PCs, operands and call links.
"""

from dataclasses import dataclass, replace
import os
from pathlib import Path
import struct
from typing import NamedTuple

import leaf_runtime as rv


_CHILD_SHA = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
_COMPARATOR_SHA = "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b"
_SRAM_BYTES = 0x3000
_PLANS = ((1, "dirty", 1), (4, "mixed", 1), (11, "equal", 2), (23, "dirty", 2))
_SIDES = ("parent", "child")
_EFFECTS = [[a, 4, v] for a, v in rv.WORDS]
# LEAF's caller geometry, recoverable from its entry RA/SP/GP and leaf_run's
# seed-dependent offsets. These are not the replay tool's caller or stack.
_CALLER, _SP, _GP = 0x46510000, 0x46442E00, 0x3E9013A8
_SCOPE = "Only ordinary guest callers of an unused SRAM descriptor table; no hardware or lock acquisition."
_need, _same, _sha = rv._need, rv._compare, rv._sha


@dataclass(frozen=True)
class _Receipts:
    images: rv.Inputs
    pair: dict
    leaf: dict
    boot: dict
    digests: dict


def _read_inputs():
    def env(name):
        value = os.environ.get(name)
        _need(value, f"missing actual input {name}")
        return Path(value)

    here = env("W28_HERE")
    raw = {name: rv._file(here / f"{name}.json", 4 << 20)
           for name in ("PAIR", "LEAF", "BOOT")}
    images = rv.Inputs(*(rv._file(env("W28_" + name), rv.MAX_FILE) for name in
                         ("PARENT_CODE", "CHILD_CODE", "ELF", "SELECTED_CODE")))
    return _Receipts(images, *(rv._parse_evidence(raw[n]) for n in ("PAIR", "LEAF", "BOOT")),
                     {name: _sha(data) for name, data in raw.items()})


class _Insn(NamedTuple):
    pc: int
    size: int
    word: int

    @property
    def end(self):
        return self.pc + self.size


def _fetch(code, pc, end):
    off = pc - rv.CODE_BASE
    _need(pc % 2 == 0 and 0 <= off <= len(code) - 2 and pc + 2 <= end,
          f"bad instruction fetch at {pc:#x}")
    half, = struct.unpack_from("<H", code, off)
    if half & 3 != 3:
        return _Insn(pc, 2, half)
    _need(half & 31 != 31 and off + 4 <= len(code) and pc + 4 <= end,
          f"instruction overruns its linked extent at {pc:#x}")
    return _Insn(pc, 4, struct.unpack_from("<I", code, off)[0])


def _listing(code, span):
    pc = span.lo
    while pc < span.hi:
        insn = _fetch(code, pc, span.hi)
        yield insn
        pc = insn.end


def _no_read(*_):
    raise rv.LeafError("unexpected memory read in the straight-line descriptor code")


def _jump(insn, previous=None):
    """Static (destination register, target), for direct or linked local jumps."""
    pc, n, w = insn
    if n == 4 and w & 0x7F == 0x6F:
        return (w >> 7) & 31, (pc + rv._jal_offset(w)) & rv.MASK
    if n == 2 and w & 0xE003 in (0x2001, 0xA001):  # RV32 c.jal / c.j
        effect = rv._decode(w, n, pc, [0] * 32, _no_read)
        return effect.rd, effect.next_pc
    if n == 4 and w & 0x707F == 0x67 and previous and previous.size == 4:
        p = previous.word
        base = (w >> 15) & 31
        if base and (p >> 7) & 31 == base and p & 0x7F in (0x17, 0x37):
            value = p & 0xFFFFF000
            if p & 0x7F == 0x17:  # AUIPC/JALR (unrelaxed linked call)
                value += previous.pc
            return (w >> 7) & 31, (value + rv._sx(w >> 20, 12)) & (rv.MASK - 1)
    return None


def _route_link(code, span, callee, rejoin=None):
    previous = None
    jumps = []
    for insn in _listing(code, span):
        jumps.append((insn, _jump(insn, previous)))
        previous = insn
    links = [i.end for i, j in jumps if j == (1, callee)]
    _need(len(links) == 1 and span.has(links[0]), "route has no unique local C call/link")
    if rejoin is not None:
        rejoins = [i.pc for i, j in jumps if j == (0, rejoin)]
        _need(len(rejoins) == 1 and rejoins[0] >= links[0], "no standalone jump back to native ret")
    return links[0]


def _store_opcode(insn):
    if insn.size == 2:
        form = insn.word & 0xE003
        if form in (0xC000, 0xC002):
            return ("c.sw" if form == 0xC000 else "c.swsp"), 4
    elif insn.word & 0x7F == 0x23:
        f = (insn.word >> 12) & 7
        if f < 3:
            return ("sb", "sh", "sw")[f], 1 << f
    raise rv.LeafError(f"not a decoded store at {insn.pc:#x}")


def _project(listing, entry):
    """Local operand check over the listing from the bound flat image.

    The native leaf starts with its public registers. The compiled C stores
    must resolve from their own straight-line instructions, not invented
    callee GPRs. Neither body is allowed to read memory in this check.
    """
    _need(listing and (listing[-1].size, listing[-1].word) in
          ((2, 0x8082), (4, 0x00008067)), "missing local return via ra")
    regs = entry.copy()
    events = []
    for insn in listing[:-1]:
        pc, n, w = insn
        branch = (w & 0x7F == 0x63) if n == 4 else (w & 0xC003 == 0xC001)
        _need(not branch, f"unexpected branch in straight-line descriptor code at {pc:#x}")
        try:
            effect = rv._decode(w, n, pc, regs, _no_read)
        except TypeError as error:
            raise rv.LeafError(f"unknown operand in descriptor code at {pc:#x}") from error
        _need(not effect.jump and effect.next_pc == insn.end, f"unexpected transfer at {pc:#x}")
        if effect.store is not None:
            _need(_store_opcode(insn)[1] == effect.store[1], f"store width decoding at {pc:#x}")
            events.append([pc, *effect.store])
        if effect.rd:
            regs[effect.rd] = effect.value
    _same([e[1:] for e in events], _EFFECTS, "CODE.descriptor_operands")
    return events, regs


def _seed(index, mode):
    buf = bytearray((17 * i + 31 * index) & 255 for i in range(_SRAM_BYTES))
    for slot, (addr, value) in enumerate(rv.WORDS):
        if mode == "equal" or (mode == "mixed" and slot % 2 == 0):
            struct.pack_into("<I", buf, addr - rv.SRAM_BASE, value)
    return buf


def _write_logged(buf, events):
    for _, addr, width, value in events:
        off = addr - rv.SRAM_BASE
        _need(width == 4 and off % 4 == 0 and 0 <= off <= len(buf) - width,
              "logged word outside the fresh SRAM slab")
        struct.pack_into("<I", buf, off, value)


def _memory(buf):
    return {"after": _sha(buf), "words": [struct.unpack_from("<I", buf, addr - rv.SRAM_BASE)[0]
                                         for addr, _ in rv.WORDS]}


def _caller(index, count):
    # Reconstruct the two absolute-call instructions from the observed t0,
    # entry target and eight-byte link stride; check the complete program hash
    # including the ebreak sentinel (not a claim it was executed).
    high = (rv.ENTRY + 0x800) & ~0xFFF
    low = (rv.ENTRY - high) & 0xFFF
    program = struct.pack("<II", high | 0x2B7, (low << 20) | 0x280E7) * count
    program += struct.pack("<I", 0x00100073)
    regs = [0] + [(0x8012A53D * (i + 1) + 0x10031 * index) & rv.MASK for i in range(1, 32)]
    regs[2], regs[3] = _SP - 16 * (index % 4), _GP + 16 * (index % 3)
    entries, joins = [], []
    for i in range(count):
        regs[1], regs[5] = _CALLER + (index % 4) * 0x20 + 8 * (i + 1), high
        entries.append(regs.copy())
        regs[11:16] = [28, 29, 19, 20, rv.WORDS[-2][0]]
        joins.append(regs.copy())
    return _sha(program), entries, joins


def _case(rows, key, plan, native, c_events, source):
    index, mode, count = plan
    before = _seed(index, mode)
    before_sha = _sha(before)
    program, entries, joins = _caller(index, count)
    _need(type(rows) is dict and rows.keys() == set(_SIDES), f"wrong case sides at {key}")
    native_events = []
    for entry, join in zip(entries, joins):
        events, regs = _project(native, entry)
        _same([e[0] for e in events], list(rv.NATIVE_PCS), "CODE.native_store_pcs")
        _same(regs, join, "CODE.native_join_registers")
        native_events.extend(events)
    for side, expected_events, sources, depth in (
        ("parent", native_events, [], 0), ("child", c_events * count, [source] * count, 64)
    ):
        row = rows[side]
        label = f"LEAF.cases.{key}.{side}"
        _need(type(row) is dict, f"wrong case record at {label}")
        _same(row.get("events"), expected_events, label + ".events")
        observed = row["events"]
        buf = before.copy()
        returns = []
        for i, join in enumerate(joins):
            _write_logged(buf, observed[8*i:8*(i+1)])
            returns.append({"link": join[1], "registers": join, "ram": _sha(buf), "stores": 8 * (i + 1)})
        _same(row, dict(before=before_sha, **_memory(buf), entries=entries, joins=joins,
                        returns=returns, events=observed, source=sources, halt=None,
                        stack_depth=depth, program=program), label)
    return {"before": before_sha, **_memory(buf), "program": program, "returns_per_image": count,
            "stores_per_image": 8 * count, "stack_depth": {s: rows[s]["stack_depth"] for s in _SIDES}}


def _prefix(rows, key, cut, full, index, mode):
    _need(type(rows) is dict and rows.keys() == set(_SIDES), f"wrong prefix sides at {key}")
    stop_pcs = {}
    for side in _SIDES:
        whole = full[side]
        label = f"LEAF.prefixes.{key}.{side}"
        row = rows[side]
        _need(type(row) is dict, f"wrong prefix record at {label}")
        _same(row.get("events"), whole["events"][:cut], label + ".events")
        halt = whole["events"][cut][:3]  # the next store, NOT among the executed events
        buf = _seed(index, mode)
        _write_logged(buf, row["events"])
        _same(row, dict(before=whole["before"], **_memory(buf), halt=halt,
                        events=row["events"], program=whole["program"]), label)
        stop_pcs[side] = halt[0]
    return {"after": _sha(buf), "stores_per_image": cut, "stop_pcs": stop_pcs}


def _cold(boot, build, images, c_events, desc):
    """Check cold descriptor reach separately; don't use its stores as leaf returns."""
    _same(boot.get("observer_writes"), False, "BOOT.observer_writes")
    phases = boot["phases"]
    _same(set(phases), set(_SIDES), "BOOT.phases.sides")
    route_symbols = build["symbols"]
    layout = route_symbols["w28_boot_route"]
    cold_route = rv.Span(layout["pc"], layout["pc"] + layout["bytes"])
    link = _route_link(images.child, cold_route, desc.lo)
    path = build["paths"]["boot"]
    _same(path["callee"], rv.DESCRIPTORS, "PAIR.build.paths.boot.callee")
    _same(path["site"], rv.SITES[1], "PAIR.build.paths.boot.site")
    site = _fetch(images.child, path["site"], path["site"] + 4)
    _same(_jump(site), (0, cold_route.lo), "CODE.cold_dispatch")
    builder = build["sections"][".setup_builder"]
    _need(builder["pc"] <= path["site"] < path["join"] <= builder["pc"] + builder["bytes"],
          "invalid cold native descriptor extent")
    parent_listing = {i.pc: i for i in _listing(images.parent, rv.Span(builder["pc"], path["join"]))}
    visits, sites = {}, {}
    for side in _SIDES:
        row = phases[side]
        _same(row.get("standalone"), 0, f"BOOT.phases.{side}.standalone")
        visits[side] = row["standalone"]
        calls = [c for c in row["calls"] if c[0] == "boot"]
        _same(calls, [] if side == "parent" else [["boot", "descriptors", desc.lo, link]],
              f"BOOT.phases.{side}.boot_calls")
        stores = [s for s in row["stores"] if s["phase"] == "boot"]
        _same([[s["cell"], s["width"], s["value"]] for s in stores], _EFFECTS,
              f"BOOT.phases.{side}.boot_effects")
        pcs = [s["pc"] for s in stores]
        if side == "child":
            _same(pcs, [e[0] for e in c_events], "BOOT.child.compiled_descriptor_pcs")
        else:
            _need(pcs == sorted(set(pcs)) and all(pc in parent_listing for pc in pcs),
                  "BOOT.parent stores not ordered at instruction starts in the inline builder")
        for s in stores:
            insn = (parent_listing[s["pc"]] if side == "parent"
                    else _fetch(images.child, s["pc"], desc.hi))
            _same(s["instruction"], insn.word, f"BOOT.phases.{side}.instruction@{insn.pc:#x}")
            _same(s["width"], _store_opcode(insn)[1], f"BOOT.phases.{side}.width@{insn.pc:#x}")
        sites[side] = pcs
    return {"standalone_visits": visits, "descriptor_store_pcs": sites,
            "child_descriptor_call": {"entry": desc.lo, "link": link},
            "scope": "BOOT descriptor phase only; inline native vs compiled, not a public leaf call"}


def _verify(inputs):
    images, record = inputs.images, inputs.leaf
    build = inputs.pair["build"]
    code_hashes = {s: _sha(getattr(images, s)) for s in (*_SIDES, "selected", "elf")}
    # The loader's "parent" row is the production comparator, not W27.
    comparator_pin = inputs.pair["loader"]["rows"]["parent"]["copied"]
    _same(comparator_pin, _COMPARATOR_SHA, "PAIR.loader.rows.parent.copied")
    _same(code_hashes, {"parent": rv.W27_SHA256, "child": _CHILD_SHA, "selected": comparator_pin,
                        "elf": build["elf"]}, "W28.input_digests")
    _need(code_hashes["selected"] not in (code_hashes["parent"], code_hashes["child"]),
          "W28.input_digests.selected must be distinct from the W27 parent and W28 child")
    _same(build["parent_code"], code_hashes["parent"], "PAIR.build.parent_code")
    _same(build["code"], code_hashes["child"], "PAIR.build.code")
    off, size = rv.ENTRY - rv.CODE_BASE, rv.LEAF_END - rv.ENTRY
    _same(rv._slice(images.selected, off, size, "selected standalone CODE"),
          rv._slice(images.parent, off, size, "W27 standalone CODE"), "CODE.selected.standalone")
    _same(inputs.boot.get("pair"), inputs.digests["PAIR"], "BOOT.pair")
    _same(set(record), {"pair", "standalone", "cases", "prefixes", "physical", "modeled_callees", "scope"},
          "LEAF.fields")
    _same({k: record[k] for k in ("pair", "standalone", "physical", "modeled_callees", "scope")},
          dict(pair=inputs.digests["PAIR"], standalone=rv.ENTRY, physical=False,
               modeled_callees=[], scope=_SCOPE), "LEAF.binding")

    # Baseline's optional selected slot is a child alias, not this comparator.
    route, desc = rv._layout(replace(images, selected=None), pinned=True)
    for name, span in ((rv.ROUTE, route), (rv.DESCRIPTORS, desc)):
        _same(build["symbols"][name], {"pc": span.lo, "bytes": span.hi - span.lo}, f"PAIR.symbols.{name}")
    _same(build["paths"]["stand"], dict(site=rv.ENTRY, join=rv.RET, callee=rv.DESCRIPTORS), "PAIR.paths.stand")
    _same(_jump(_fetch(images.child, rv.ENTRY, rv.ENTRY + 4)), (0, route.lo), "CODE.stand_dispatch")
    _same(_fetch(images.child, rv.RET, rv.LEAF_END).word, 0x8082, "CODE.child.native_ret")
    link = _route_link(images.child, route, desc.lo, rejoin=rv.RET)

    native = list(_listing(images.parent, rv.Span(rv.ENTRY, rv.LEAF_END)))
    _same(native[-1], _Insn(rv.RET, 2, 0x8082), "CODE.parent.native_ret")
    compiled = list(_listing(images.child, desc))
    c_events, _ = _project(compiled, [0] + [None] * 31)
    catalog = {f"{i}:{mode}:{n}": (i, mode, n) for i, mode, n in _PLANS}
    prefix_catalog = {f"{key}/{cut}": (key, cut) for key in ("1:dirty:1", "4:mixed:1") for cut in range(8)}
    _need(type(record["cases"]) is dict and type(record["prefixes"]) is dict, "LEAF case maps required")
    _same(set(record["cases"]), set(catalog), "LEAF.case_keys")
    _same(set(record["prefixes"]), set(prefix_catalog), "LEAF.prefix_keys")
    cases = {key: _case(record["cases"][key], key, plan, native, c_events, [desc.lo, link])
             for key, plan in catalog.items()}
    prefixes = {key: _prefix(record["prefixes"][key], key, cut, record["cases"][full], *catalog[full][:2])
                for key, (full, cut) in prefix_catalog.items()}

    sites = {}
    for side, listing, pcs in (("parent", native, rv.NATIVE_PCS), ("child", compiled, [e[0] for e in c_events])):
        by_pc = {i.pc: i for i in listing}
        sites[side] = [dict(pc=pc, instruction_bytes=by_pc[pc].size,
                            mnemonic=_store_opcode(by_pc[pc])[0], width=_store_opcode(by_pc[pc])[1]) for pc in pcs]
    return {"schema": "w28-leaf-actual/v1", "receipts": inputs.digests, "images": code_hashes,
            "physical": False, "modeled_callees": [],
            "standalone": {"entry": rv.ENTRY, "native_return": rv.RET, "sram_base": rv.SRAM_BASE,
                           "sram_bytes": _SRAM_BYTES, "case_count": len(cases), "prefix_count": len(prefixes),
                           "public_returns_per_image": sum(c["returns_per_image"] for c in cases.values()),
                           "stores_per_image": sum(c["stores_per_image"] for c in cases.values()),
                           "child_descriptor_call": {"entry": desc.lo, "link": link},
                           "store_sites": sites, "cases": cases, "prefixes": prefixes},
            "cold": _cold(inputs.boot, build, images, c_events, desc)}


def check():
    """Validate the supplied actual files; no fallback, guest runner, or input writes."""
    return _verify(_read_inputs())
