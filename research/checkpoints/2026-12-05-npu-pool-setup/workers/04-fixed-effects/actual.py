"""Qualify the measured W28 fixed effects against W26, read-only (role 04)."""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import struct

import effects
import fill_hashes
import rv_evidence as rv

BASE = 0x84000000
# Logical CPU SRAM coordinate: s4's gp-relative fixed cells agree here.
# This is not a getter result or a physical mapping.
GP = 0x3E9013A8
SCOPE = "cold-pool-setup/actual-registers-and-worker-progress"
W28_PAIR = "27e83285122c8b62ac5746627b1935bfb08b942345d7dd639328b024ff5c1d9f"
CODE_SHA = {
    "parent": "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71",
    "child": "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c",
}
SIDES = ("parent", "child")
# s5 stationary replaced windows; endings are not call return links.
PHASES = {
    "boot": ("descriptors", 0x84004E78, 0x84004EC6),
    "small_ptr": ("pointer", 0x84004ECA, 0x84004ECE),
    "small_clear": ("clear_small", 0x84004EE4, 0x84004EEC),
    "regular_ptr": ("pointer", 0x84004EEE, 0x84004EF2),
    "finish": ("finish", 0x84004F34, 0x84004F44),
}
GROUPS = ("boot",) * 8 + ("small_ptr", "small_clear", "small_clear", "regular_ptr") + ("finish",) * 3
SPECS = tuple(zip(GROUPS, (s for s in effects._COLD if s[0] == "store")))
NATIVE_FILL_START = {"small": 0x84004ECE, "regular": 0x84004EF2, "zero": 0x84004F16}
GETTER_PHASE = {"small_ptr": "8a", "regular_ptr": "12", "finish": "1d"}
PUBLIC_LINK = 0x84000170
BUILDER = 0x84004E76
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
same, need = effects._same, rv.need


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def _normalized(obj):
    return _sha(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def _digest(x, where):
    need(type(x) is str and DIGEST.fullmatch(x) is not None, f"{where}: invalid SHA-256")


def _read_env(name):
    # Explicit s1 paths only. Bound regular-file reads; no external command.
    path = Path(os.environ[name])
    need(path.is_file(), f"{name}: expected a regular file")
    with path.open("rb") as f:
        b = f.read((16 << 20) + 1)
    need(len(b) <= 16 << 20, f"{name}: file too large")
    return b


@dataclass(frozen=True)
class View:
    base: int
    data: bytes

    def read(self, pc, n):
        i = pc - self.base
        need(0 <= i <= len(self.data) - n, f"CODE/ELF: PC {pc:#x} outside audited slice")
        return self.data[i:i + n]


def _string(data, off):
    need(0 <= off < len(data), "ELF: name offset out of bounds")
    end = data.find(b"\0", off)
    need(end != -1, "ELF: unterminated name")
    return data[off:end].decode("ascii")


class Elf32:
    """Minimal read-only section/symbol reader for the supplied linked RV32 ELFs."""
    def __init__(self, data):
        self.v = View(0, data)
        need(len(data) >= 52 and data[:7] == b"\x7fELF\x01\x01\x01", "ELF: not ELF32 little-endian")
        hdr = struct.unpack_from("<HHIIIIIHHHHHH", data, 16)
        need(hdr[1] == 243 and hdr[10] == 40 and 0 < hdr[12] < hdr[11], "ELF: invalid RV32 section table")
        self.headers = [struct.unpack("<10I", self.v.read(hdr[5] + 40 * i, 40)) for i in range(hdr[11])]
        names = self._section_data(self.headers[hdr[12]])
        self.by_name = {_string(names, h[0]): (i, h) for i, h in enumerate(self.headers)}

    def _section_data(self, h):
        need(h[1] != 8, "ELF: unexpected NOBITS section")
        return self.v.read(h[4], h[5])

    def section(self, name):
        need(name in self.by_name, f"ELF: missing {name}")
        _, h = self.by_name[name]
        return View(h[3], self._section_data(h))

    def symbols(self, wanted):
        need(".symtab" in self.by_name, "ELF: missing symbols")
        _, h = self.by_name[".symtab"]
        need(h[1] == 2 and h[9] == 16 and h[6] < len(self.headers), "ELF: invalid symbol table")
        strings = self._section_data(self.headers[h[6]])
        result = {}
        for name_off, pc, size, info, _other, index in struct.iter_unpack("<IIIBBH", self._section_data(h)):
            name = _string(strings, name_off)
            if name not in wanted or not 0 < index < len(self.headers):
                continue
            section = self.headers[index]
            need(name not in result and 0 < size and section[3] <= pc <= section[3] + section[5] - size,
                 f"ELF: invalid extent for {name}")
            result[name] = {"pc": pc, "bytes": size}
        need(result.keys() == wanted, "ELF: missing W28 effect functions")
        return result


@dataclass(frozen=True)
class Inputs:
    boot: dict
    pair: dict
    linked: dict
    w26: dict
    capacity: dict
    w27: dict
    code: dict
    elf: dict


def _load():
    r = effects.read_report
    w28, w27, w26 = (Path(os.environ[k]) for k in ("W28_HERE", "W27_HERE", "W26_HERE"))
    return Inputs(r(w28 / "BOOT.json"), r(w28 / "PAIR.json"), r(w28 / "LINKED.json"),
                  r(w26 / "BOOT.json"), r(w26 / "CAPACITY.json"), r(w27 / "BOOT.json"),
                  {s: View(BASE, _read_env(f"W28_{s.upper()}_CODE")) for s in SIDES},
                  {s: _read_env(k) for s, k in (("child", "W28_ELF"), ("parent", "W28_PARENT_ELF"),
                                              ("stock", "W28_REFERENCE_ELF"))})


@dataclass(frozen=True)
class Layout:
    stock: View
    native: dict
    symbols: dict
    code: dict


def _bind(data):
    build = data.pair["build"]
    same(data.pair["physical"], False, "PAIR.physical")
    same(data.pair["production_selected"], False, "PAIR.production_selected")
    same(data.linked["pair"], W28_PAIR, "LINKED.pair")
    same(data.linked["physical"], False, "LINKED.physical")
    same(data.linked["elf"], build["elf"], "LINKED.elf")
    for side, member in (("parent", "parent_code"), ("child", "code")):
        code = data.code[side]
        same(build[member], CODE_SHA[side], f"PAIR.{member}")
        same(_sha(code.data), CODE_SHA[side], f"{side} CODE SHA")
        same(data.boot["cohorts"][side]["pre"]["code"],
             {"base": BASE, "bytes": len(code.data), "sha256": CODE_SHA[side]}, f"{side} pre.code")
    files = {}
    for variant, b in data.elf.items():
        same(_sha(b), build["stationary"][variant]["elf"], f"{variant} ELF SHA")
        files[variant] = Elf32(b)
    same(_sha(data.elf["child"]), build["elf"], "PAIR.build.elf")
    sizes = {".setup_leaf": 66, ".setup_builder": 212, ".setup_routes": 952, ".setup_text": 82}
    effects._keys(build["sections"], sizes, "PAIR.build.sections")
    for name, n in sizes.items():
        sec = files["child"].section(name)
        same(len(sec.data), n, f"{name} complete section size")
        same(build["sections"][name], {"pc": sec.base, "bytes": n, "sha256": _sha(sec.data)}, name)
        need(sec.data == data.code["child"].read(sec.base, n), f"{name}: child CODE does not match ELF")
    for variant, elf in files.items():
        for name in (".setup_leaf", ".setup_builder"):
            sec = elf.section(name)
            same(len(sec.data), sizes[name], f"{variant} {name} complete section size")
            same(_sha(sec.data), build["stationary"][variant]["bodies"][name], f"{variant} {name} SHA")
            same(sec.base, build["sections"][name]["pc"], f"{variant} {name} base")
            if variant != "stock":
                need(sec.data == data.code[variant].read(sec.base, len(sec.data)), f"{variant} {name}: CODE/ELF differs")
    parent, child = (data.code[s] for s in SIDES)
    same(len(parent.data), len(child.data), "CODE extent")
    delta = sum(a != b for a, b in zip(parent.data, child.data))
    same(delta, 998, "CODE byte delta")  # s1 measured layout, not Ghidra reachability bytes
    same(build["different_code_bytes"], delta, "PAIR CODE byte delta")
    stationary_delta = 0
    for name in (".setup_leaf", ".setup_builder"):
        p, c = (files[s].section(name).data for s in SIDES)
        stationary_delta += sum(a != b for a, b in zip(p, c))
    same(stationary_delta, 24, "stationary CODE byte delta")
    wanted = {f"w28_{p}_route" for p in PHASES} | {f"w28_{x[0]}" for x in PHASES.values()}
    symbols = files["child"].symbols(wanted)
    for name, spec in symbols.items():
        same(build["symbols"][name], spec, f"PAIR symbol {name}")
        linked = data.linked["symbols"][name]
        same({"pc": linked["pc"], "bytes": linked["elf_bytes"]}, spec, f"LINKED symbol {name}")
        sec = files["child"].section(".setup_routes" if name.endswith("_route") else ".setup_text")
        sec.read(spec["pc"], spec["bytes"])
    stock = files["stock"].section(".setup_builder")
    same(stock.base, BUILDER, "stock builder entry")
    return Layout(stock, rv.scan(stock.read, stock.base, stock.base + len(stock.data)), symbols, data.code)


def _secondary_visits():
    callers = "8f6e a3f6 aedc b0a6 b432 b6ba b7e8 bd96 bea8 c284 cb0e e3fc".split()
    edges = "8fae 9008 a58c b03e b100 b408 b4e0 b766 b894 bda2 beb4 c5ee c6d6 c6ee c7ec c90c ccce cd08 e680".split()
    return {**{f"caller-8400{x}": int(x in ("cb0e", "e3fc")) for x in callers},
            **{f"edge-8400{x}": 0 for x in edges},
            **dict.fromkeys(("secondary_C", "secondary_pop", "secondary_put", "secondary_select"), 0)}


def _inherited(data):
    """Check the entire native and source W26 initializer contract, then W28 detail."""
    w26, boot, cap = data.w26, data.boot, data.capacity
    effects.verify_w26(w26)
    for k, v in dict(schema="w28-pool-setup/v1", scope=SCOPE, pair=W28_PAIR, physical=False,
                     observer_writes=False).items():
        same(boot[k], v, f"W28 BOOT.{k}")
    if "forced_ready" in boot:
        same(boot["forced_ready"], False, "W28 BOOT.forced_ready")
    same(cap["pair"], w26["pair"], "W26 CAPACITY pair")
    same(cap["physical"], False, "W26 CAPACITY.physical")
    same(cap["cell"], 1049627584, "W26 CAPACITY logical cell")
    limit = {"samples": dict.fromkeys(("builder_entry", "builder_return", "published", "parked"), 28672),
             "reads": [{"count": 2048, "hart": 0, "pc": 2214948922, "value": 28672}]}
    for side in SIDES:
        same(cap["cohorts"][side], limit, f"W26 {side} observed limit")
    old = w26["cohorts"]["child"]
    initializer = w26["initializer"]["child"]
    cross = {"inherited": _normalized({k: v for k, v in old.items() if k != "pre"}),
             "builder": _normalized(initializer), "capacity": _normalized(cap["cohorts"]["child"])}
    old27 = data.w27["cohorts"]["child"]
    same(old27["pre"]["code"], boot["cohorts"]["parent"]["pre"]["code"], "W27 child to W28 parent CODE")
    for k in cross:
        member = "inherited_cohort" if k == "inherited" else k
        same(old27[member], cross[k], f"W27 {member} W26 tie-back")
    park = {"admission": 0, "parked": [1] * 8}
    same(old["parked_samples"][-1], park, "W26 final park observation")
    same(old27["park"], park, "W27 park observation")
    for k, old_key, count in (("allocated_ids", "allocated_id_count", 2048),
                              ("descriptor_effects", "descriptor_count", 8192)):
        same(old[old_key], count, f"W26 {old_key}")
        same(old27[k], count, f"W27 {k}")
    effects._keys(boot["cohorts"], SIDES, "W28 cohorts")
    effects._keys(boot["phases"], SIDES, "W28 phases")
    for side in SIDES:
        c = boot["cohorts"][side]
        for k, v in cross.items():
            same(c[k], v, f"W28 {side} {k} W26 tie-back")
        same(c["initializer"], initializer, f"W28 {side} measured initializer")
        same(c["limit"], limit, f"W28 {side} measured limit")
        same(c["allocated_ids"], 2048, f"W28 {side} allocated ids")
        same(c["descriptor_effects"], 8192, f"W28 {side} descriptor effects")
        same(c["park"], park, f"W28 {side} park observation")
        same(c["terminal_pcs"], old["terminal_pcs"], f"W28 {side} terminal PCs")
        same(c["secondary_visits"], _secondary_visits(), f"W28 {side} secondary chronology")
        p = c["pre"]["runtime_data"]
        same(p["base"], 1049624576, f"W28 {side} reported DATA base")
        same(p["bytes"], 25728, f"W28 {side} reported DATA extent")
        _digest(p["sha256"], f"W28 {side} reported DATA SHA")
    return cross


def _propagate(program, start, stop, state):
    """Straight-line operand inference; do not retain unknown registers."""
    for pc, i in program.items():
        if start <= pc < stop and not state.data(pc, i):
            # No data claim across an unmodelled operation/control transfer.
            state.r[1:] = [None] * 31
            state.local.clear()
    return state


def _selectors(layout, initializer):
    links = []
    starts = (BUILDER, effects._FILL["small"].rejoin, effects._FILL["zero"].rejoin)
    stores = (PHASES["small_ptr"][1], PHASES["regular_ptr"][1], PHASES["finish"][1])
    for (selector, link, _sp), start, original_store in zip(initializer["getters"], starts, stores):
        pc, callee = rv.call_ending(layout.stock.read, link, ops=layout.native)
        i = layout.native[pc]
        for side, view in layout.code.items():
            same(rv.decode(view.read, pc).word, i.word, f"{side}: selector call word {selector:#x}")
            same(rv.call_ending(view.read, link, callee, {pc: rv.decode(view.read, pc)}), (pc, callee),
                 f"{side}: selector call target/link {selector:#x}")
            view.read(callee, 2)
        # The receipt names the selector, not a complete getter ABI. Where
        # constant propagation agrees at a0, report that as extra evidence.
        arg = _propagate(layout.native, start, pc, rv.State({3: GP})).r[10]
        links.append({"selector": selector, "site": pc, "entry": callee, "link": link,
                      "native_publication": original_store, "instruction_bytes": i.size,
                      "argument": "decoded_a0_and_recorded" if arg == selector else "recorded"})
    wait = next(row for row in initializer["sequence"] if row[0] == "wait")
    link = wait[2]
    pc, callee = rv.call_ending(layout.stock.read, link, ops=layout.native)
    for side, view in layout.code.items():
        same(rv.decode(view.read, pc).word, layout.native[pc].word, f"{side} wait instruction")
        same(rv.call_ending(view.read, link, callee, {pc: rv.decode(view.read, pc)}), (pc, callee), f"{side} wait link")
    return links, {"argument": wait[1], "site": pc, "entry": callee, "link": link, "resident_reads": initializer["resident_reads"]}


def _stage_checks(boot):
    p = boot["phases"]
    same(p["parent"]["stages"], p["child"]["stages"], "parent/child stage snapshots")
    frame = effects._SP
    for side in SIDES:
        stages = p[side]["stages"]
        effects._keys(stages, PHASES, f"{side} stages")
        for name, pair in stages.items():
            effects._keys(pair, ("before", "after"), f"{side} {name} snapshot boundaries")
            ra = {"small_ptr": 0x84004ECA, "small_clear": 0x84004ECA,
                  "regular_ptr": 0x84004EEE}.get(name, PUBLIC_LINK)
            for boundary, obs in pair.items():
                effects._keys(obs, ("gpr", "sp", "ra"), f"{side} {name}.{boundary}")
                _digest(obs["gpr"], f"{side} {name}.{boundary}.gpr")
                same(obs["ra"], ra, f"{side} {name}.{boundary}.ra")
                same(obs["sp"], frame + 16 * (name == "boot" and boundary == "before"),
                     f"{side} {name}.{boundary}.sp")
            if name in ("small_ptr", "regular_ptr", "small_clear"):
                same(pair["before"], pair["after"], f"{side} {name} state preservation")


def _section_ops(view, sym):
    return rv.scan(view.read, sym["pc"], sym["pc"] + sym["bytes"])


def _fixed(data, layout, boot=None):
    """Check all measured store rows and decode both actual store schedules."""
    boot = data.boot if boot is None else boot
    _stage_checks(boot)
    p = boot["phases"]
    width_list = []
    for side in SIDES:
        same(p[side]["standalone"], 0, f"{side} cold standalone entries")
        effects._list(p[side]["stores"], len(SPECS), f"{side} stores")
    same(p["parent"]["calls"], [], "parent C calls")
    child_view, parent_view = layout.code["child"], layout.code["parent"]
    models = {}
    calls = []
    for phase, (short, start, end) in PHASES.items():
        f = f"w28_{short}"
        same(data.pair["build"]["paths"][phase], {"callee": f, "site": start, "join": end}, f"PAIR {phase} path")
        function = layout.symbols[f]
        route = layout.symbols[f"w28_{phase}_route"]
        entry = rv.decode(child_view.read, start)
        need(entry.op == "jal" and entry.rd == 0 and rv.target(child_view.read, start, entry) == route["pc"],
             f"{phase}: stationary bytes do not jump to linked route")
        route_ops = _section_ops(child_view, route)
        candidates = [(pc, i) for pc, i in route_ops.items()
                      if i.rd == 1 and rv.target(child_view.read, pc, i) == function["pc"]]
        need(len(candidates) == 1, f"{phase}: no unique linked C call")
        call_site, i = candidates[0]
        link = call_site + i.size
        need(any(pc >= link and insn.rd == 0 and rv.target(child_view.read, pc, insn) == end
                 for pc, insn in route_ops.items()), f"{phase}: missing route rejoin to native join")
        calls.append([phase, short, function["pc"], link])
        source_ops = _section_ops(child_view, function)
        ret = next(reversed(source_ops.values()))
        need((ret.op, ret.rd, ret.a, ret.imm) == ("jalr", 0, 1, 0), f"{f}: not a direct return to the decoded link")
        native_start = {"boot": BUILDER, "small_clear": effects._FILL["small"].rejoin,
                        "finish": 0x84004F2C}.get(phase, start)
        seed = {2: p["parent"]["stages"][phase]["before"]["sp"], 3: GP,
                1: p["parent"]["stages"][phase]["before"]["ra"]}
        if phase in GETTER_PHASE:
            seed[10] = GETTER_PHASE[phase]
        initial = _propagate(layout.native, native_start, start, rv.State(seed))
        src_state = _propagate(route_ops, route["pc"], call_site,
                               rv.State(enumerate(initial.r), initial.local))
        native_ops = {pc: j for pc, j in layout.native.items() if start <= pc < end}
        models[phase] = {"parent": (native_ops, initial), "child": (source_ops, src_state),
                         "function": f, "link": link}
    same(p["child"]["calls"], calls, "child C calls and actual return links")
    all_pcs, static_counts = {}, {s: {"cell": 0, "value": 0} for s in SIDES}
    for phase, model in models.items():
        for side in SIDES:
            ops, state = model[side]
            stores = []
            for pc, i in ops.items():
                if i.op in rv.STORE and (side == "child" or i.a != 2):
                    stores.append((pc, i, state.addr(i), state.r[i.b]))
                if i.op != "jalr":
                    _propagate({pc: i}, pc, pc + i.size, state)
            same(len(stores), GROUPS.count(phase), f"{side} {phase} static fixed store count")
            all_pcs[(side, phase)] = iter(stores)
    assigned = set()
    for index, (phase, (_tag, role, width, value, region, off)) in enumerate(SPECS):
        cell = (GP if region == b"G" else effects._SRAM) + off
        need(cell % width == 0 and not assigned.intersection(range(cell, cell + width)), f"{role}: invalid fixed-cell layout")
        assigned.update(range(cell, cell + width))
        item = {"role": role, "phase": phase, "relative_cell": [region.decode("ascii"), off],
                "width": width, "value": value, "child_function": models[phase]["function"],
                "child_call_link": models[phase]["link"]}
        for side, view in (("parent", parent_view), ("child", child_view)):
            pc, original, inferred_cell, inferred_value = next(all_pcs[side, phase])
            op = rv.decode(view.read, pc)
            same(op, original, f"{side} {role} original/native or linked instruction")
            same(rv.STORE.get(op.op), width, f"{side} {role} decoded width")
            same(p[side]["stores"][index], {"phase": phase, "cell": cell, "width": width, "pc": pc,
                                          "value": value, "instruction": op.word}, f"{side} {role} actual store")
            if inferred_cell is not None:
                same(inferred_cell, cell, f"{side} {role} decoded cell")
                static_counts[side]["cell"] += 1
            if inferred_value is not None:
                if type(inferred_value) is int:
                    inferred_value &= (1 << (width * 8)) - 1
                same(inferred_value, value, f"{side} {role} decoded value/token")
                static_counts[side]["value"] += 1
            item[side] = {"pc": pc, "opcode": op.op, "instruction_bytes": op.size}
        width_list.append(item)
    return width_list, calls, static_counts


def _fills(layout, initializer):
    programs, source_calls, independent, out = {}, {}, {}, {}
    ramp_end = effects._FILL["zero"].source_entry
    for name, f in effects._FILL.items():
        base = rv.Offset(0)
        for side in SIDES:
            read = layout.code[side].read
            call, dest = rv.call_ending(read, f.source_link, f.source_entry)
            same(rv.decode(read, f.child_pc).op, "sh", f"{side} {name} source SH")
            source_calls[side] = (call, dest)
        same(source_calls["parent"], source_calls["child"], f"{name} inherited C call")
        same(layout.native[f.parent_pc].op, "sh", f"{name} original native SH")
        source_end = f.source_entry + 0x40 if name == "zero" else ramp_end
        extent = source_end - f.source_entry
        parent, child = (layout.code[s] for s in SIDES)
        need(parent.read(f.source_entry, extent) == child.read(f.source_entry, extent), f"{name} W26 fill code changed")
        source_state = rv.State({1: f.source_link, 2: effects._SP, 3: GP, 10: base, 11: f.halfwords})
        rows = rv.table_order(child.read, f.source_entry, source_end, f.child_pc, f.halfwords, source_state, native=False)
        seeds = {1: f.ra, 2: effects._SP, 3: GP}
        load_symbols = {}
        origin = "getter return register"
        if name != "zero":
            seeds[10] = base  # native loop directly follows its getter publication
        else:
            # Model the zero-loop origin, not the contents of a physical or
            # guest memory location. If the original block obtains its base
            # by a single word load, its unknown result denotes the origin.
            # The recurrence must still use that symbol as an address and
            # terminate independently of its numerical value.
            start = NATIVE_FILL_START[name]
            loads = [pc for pc, op in layout.native.items() if start <= pc < f.parent_pc and op.op == "lw"]
            if len(loads) == 1:
                load_symbols[loads[0]] = base
                origin = "one native word load, treated as an opaque origin"
            else:
                addr_reg = layout.native[f.parent_pc].a
                if not loads and addr_reg not in seeds and addr_reg:
                    seeds[addr_reg] = base
                origin = "native live-in origin, not a concrete pointer"
        state = rv.State(seeds, {((GP + 0x7DC), 4): base}, load_symbols=load_symbols)
        orig = rv.table_order(layout.stock.read, NATIVE_FILL_START[name], f.rejoin, f.parent_pc, f.halfwords,
                              state, native=True)
        need(orig == rows, f"{name}: native and source stores differ in values or order")
        content = fill_hashes.contents(rows)
        native_order, source_order = fill_hashes.ordered(orig), fill_hashes.ordered(rows)
        loop = initializer["loops"][name]
        same(content, loop["contents"], f"{name} recomputed contents SHA")
        same(fill_hashes.contents(orig), loop["contents"], f"{name} native contents SHA")
        same(source_order, native_order, f"{name} ordered relative hashes")
        independent[name] = orig
        programs[name] = rows
        out[name] = {"halfwords": len(rows), "width": 2, "contents_sha256": content,
                     "ordered_relative_sha256": source_order, "native_ordered_relative_sha256": native_order,
                     "native_origin_basis": origin, "native_store_pc": f.parent_pc,
                     "source_store_pc": f.child_pc, "source_entry": f.source_entry,
                     "source_call": source_calls["child"][0], "source_link": f.source_link, "native_rejoin": f.rejoin}
    commitments = {n: initializer["loops"][n]["ordered"] for n in independent}
    fmt, legacy = fill_hashes.match_receipts(independent, commitments)
    for name, digest in legacy.items():
        # Source rows independently derived from the exact same code used in
        # both W28 cohorts; compare them as sequences, not just multiset hashes.
        need(programs[name] == independent[name], f"{name} source ordered reconstruction")
        same(digest, commitments[name], f"{name} recomputed receipt digest")
        out[name]["receipt_ordered_sha256"] = digest
    status = {"relative_encoding": "SHA256 of concatenated <IBH (byte offset, 2, value)",
              "receipt_encoding": fmt if fmt is not None else "not identified; published hashes checked against W26"}
    return out, status


def _inner_arrivals(view, worker, trace, outer_link, where):
    # s3 has a fixed order for these captures. The raw other-block event is
    # not another arrival attributed to an issued call.
    effects._list(trace, 11, where + " worker chronology")
    for event in trace:
        effects._list(event, 3, where + " chronology event")
    same([event[0] for event in trace[:4]],
         ["outer-call", "outer-entry", "worker-jump", "worker-target"], where + " chronology prefix")
    calls = worker["park_call"]
    effects._list(calls, 2, where + " park calls")
    entries = []
    for ordinal, event_index in enumerate((4, 9)):
        effects._list(calls[ordinal], 5, where + " park call row")
        site, word, target_pc, return_pc, call_sp = calls[ordinal]
        issue = trace[event_index]
        same(issue[:2], ["inner-call", site], where + " inner issue chronology")
        # BOOT records the JALR word; the issue-time ra in CHRONOLOGY
        # independently pins the AUIPC immediate and therefore its word.
        origin = site - 4
        issue_ra = issue[2]
        need(type(issue_ra) is int and 0 <= issue_ra <= rv.MASK and (issue_ra - origin) % 4096 == 0,
             where + " park AUIPC issue RA")
        auipc_word = ((issue_ra - origin) & rv.MASK) | 0x97  # AUIPC x1
        upper = rv.decode(view.read, origin)
        jump = rv.decode(view.read, site)
        same((upper.op, upper.size, upper.rd, upper.word), ("auipc", 4, 1, auipc_word),
             where + " park AUIPC CODE")
        same((jump.op, jump.size, jump.rd, jump.a, jump.word), ("jalr", 4, 1, 1, word),
             where + " park JALR CODE")
        effective = (origin + rv.sx(upper.imm, 32) + jump.imm) & 0xfffffffe
        same((target_pc, return_pc), (effective, site + 4), where + " park target/link")
        need(return_pc != outer_link, where + " park link aliases original outer link")
        same(trace[event_index + 1], ["inner-block", target_pc, return_pc], where + " inner block chronology")
        entries.append([target_pc, return_pc, call_sp, ordinal])
    same(worker["park_entry"], entries, where + " park arrivals (target/RA/SP/ordinal)")
    target_pc, return_pc, call_sp, _ = entries[0]
    same(trace[6], ["other-block", target_pc, return_pc], where + " extra raw block")
    ret_pc = trace[7][1]
    same(trace[7], ["guest-ret", ret_pc, return_pc], where + " guest return chronology")
    ret = rv.decode(view.read, ret_pc)
    same((ret.op, ret.rd, ret.a, ret.imm), ("jalr", 0, 1, 0), where + " guest return CODE")
    same(trace[8], ["inner-link", return_pc, return_pc], where + " inner link chronology")
    same(worker["park_link_visits"], [[return_pc, return_pc, call_sp]], where + " inner link visits")
    same(worker["terminal_pc"], entries[1][0], where + " terminal park block")


def _worker_boundary(data, layout):
    # Scope is the cold chronology, not external registration/delivery. Tie the
    # two observed owners to W27 and distinguish JAL issue from target arrival.
    first = data.w27["cohorts"]["child"]["first"]
    same(first, [[3, "caller-8400e3fc", 2214650876, 2214595180],
                 [5, "caller-8400cb0e", 2214644494, 2214651904]], "W27 first owner observations")
    chronology = effects.read_report(Path(os.environ["W28_HERE"]) / "CHRONOLOGY.json")
    same(chronology["schema"], "w28-worker-chronology/v1", "CHRONOLOGY schema")
    same(chronology["pair"], data.boot["pair"], "CHRONOLOGY to BOOT pair")
    for side in SIDES:
        view = layout.code[side]
        for hart, _label, owner, link in first:
            w = data.boot["workers"][side][str(hart)]
            where = f"{side} hart {hart}"
            same(w["owner"], owner, where + " owner")
            effects._list(w["caller"], 1, where + " callers")
            effects._list(w["entry"], 1, where + " entries")
            pc, word, sp = w["caller"][0]
            same(w["entry"], [[owner, link, sp]], where + " entry and original link")
            i = rv.decode(view.read, pc)
            same((i.op, i.rd, i.word, pc + i.size, rv.target(view.read, pc, i)),
                 ("jal", 1, word, link, owner), where + " caller CODE")
            effects._list(w["outgoing"], 1, where + " outgoing edge")
            e = w["outgoing"][0]
            i = rv.decode(view.read, e["pc"])
            same((i.op, i.rd, i.word, e["pc"] + i.size, rv.target(view.read, e["pc"], i)),
                 ("jal", 0, e["word"], e["link"], e["target"]), where + " outgoing CODE")
            for field, value in (("issued", 1), ("arrivals", 1), ("link_visits", 0), ("rd", 0)):
                same(e[field], value, where + " " + field)
            same(w["original_link_visits"], [], where + " outgoing link observations")
            same(w["registration_observed"], False, where + " external registration")
            _inner_arrivals(view, w, chronology["cohorts"][side][str(hart)], link, where)


def check():
    """Read only the canonical sandbox inputs and return bounded public findings."""
    data = _load()
    cross = _inherited(data)
    layout = _bind(data)
    initializer = data.boot["cohorts"]["child"]["initializer"]
    links, wait = _selectors(layout, initializer)
    fixed, calls, counts = _fixed(data, layout)
    fills, encodings = _fills(layout, initializer)
    _worker_boundary(data, layout)
    table_stores = sum(row["halfwords"] for row in fills.values())
    result = {"schema": "w28-fixed-effects-actual/v1", "pair": W28_PAIR, "physical": False,
              "fixed_field_stores": len(fixed), "table_stores": table_stores,
              "combined_stores": table_stores + len(fixed), "wait_calls": initializer["wait_entries"],
              "sequence": initializer["sequence"], "fixed_writes": fixed, "source_calls": calls,
              "static_fixed_operands": counts, "selector_links": links, "wait": wait,
              "pointer_check": "recorded getter equality tokens; links verified in CODE",
              "fills": fills, "fill_encodings": encodings, "w26_bindings": cross,
              "stage_snapshot_pairs_matched": 10, "limit": data.boot["cohorts"]["child"]["limit"],
              "worker_outgoing_arrivals": "reported once for each owner and side; no source-link arrival",
              "external_use": "not observed"}
    need(len(json.dumps(result, separators=(",", ":")).encode("utf-8")) < 12 * 1024, "ACTUAL report exceeds 12 KiB")
    return result


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True, separators=(",", ":")))
