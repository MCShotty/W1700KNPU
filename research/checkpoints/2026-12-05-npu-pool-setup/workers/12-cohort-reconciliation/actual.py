"""Read-only qualification of the published W28 receipts and local CODE.

This does not adapt them to cohorts.w28's expanded-trace format: the cold
fill evidence here is summarized, and the standalone fixtures are separate.
"""

from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import struct

import cohorts as c
from cohorts import digest, eq, require, sha, shape, uint, vector

BASE, CODE_BYTES = 0x84000000, 1099244
W28_CODE = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
# The native pointer store in s4 gives 0x3e901b88 - 0x7e0. All four
# GP-relative cells are checked against the actual native displacements.
COLD_GP = 0x3e9013a8
RAM_BASE, RAM_SIZE = 0x3e900000, 0x3000
SECTIONS = {".setup_leaf": (c.STAND, 66), ".setup_builder": (c.BUILDER, 212),
            ".setup_routes": (0x8405b000, 952), ".setup_text": (0x8405b3b8, 82)}
# s6 stationary detours and native joins; these are not the C return links.
PATHS = {"stand": ("descriptors", c.STAND, c.STAND_RET),
         "boot": ("descriptors", c.BUILDER + 2, 0x84004ec6),
         "small_ptr": ("pointer", 0x84004eca, 0x84004ece),
         "small_clear": ("clear_small", 0x84004ee4, 0x84004eec),
         "regular_ptr": ("pointer", 0x84004eee, 0x84004ef2),
         "finish": ("finish", 0x84004f34, 0x84004f44)}
COLD_PHASES = tuple(k for k in PATHS if k != "stand")
PHASE_ROLES = dict(zip(COLD_PHASES, (tuple(role for role, _, _ in c.DESC),
    ("secondary-pointer",), ("secondary-consumer", "secondary-producer"),
    ("regular-pointer",), ("last-pointer", "regular-consumer", "regular-producer"))))
CASES = {"1:dirty:1", "4:mixed:1", "11:equal:2", "23:dirty:2"}
DESC_DATA = [[cell, 4, value] for _, cell, value in c.DESC]
SIDE_KEYS = "parent child"


@dataclass(frozen=True)
class Inputs:
    boot26: c.Document
    capacity26: c.Document
    boot27: c.Document
    boot28: c.Document
    leaf: c.Document
    pair: c.Document
    code: dict
    pair27: c.Document | None = None
    registers: c.Document | None = None


def env_path(name):
    value = os.environ.get(name)
    require(bool(value), name + " is required")
    return Path(value)


def read_inputs():
    p26, p27, p28 = (env_path(f"W{n}_HERE") for n in (26, 27, 28))
    read = c.Document.read
    try:
        pair27 = read(p27 / "PAIR.json")
    except FileNotFoundError:  # Not needed to check the W27 BOOT cohort.
        pair27 = None
    registers = os.environ.get("W28_REGISTERS")
    return Inputs(read(p26 / "BOOT.json"), read(p26 / "CAPACITY.json"),
                  read(p27 / "BOOT.json"), read(p28 / "BOOT.json"),
                  read(p28 / "LEAF.json"), read(p28 / "PAIR.json"),
                  {k: c.bounded_file(env_path("W28_" + k.upper() + "_CODE"), CODE_BYTES)
                   for k in ("parent", "child", "selected")}, pair27,
                  read(registers) if registers else None)


def normalized(obj):
    return sha(c.canon(obj))


def reconcile(i):
    b, cap, w, boot, leaf, pair = (d.obj for d in (i.boot26, i.capacity26, i.boot27,
                                                  i.boot28, i.leaf, i.pair))
    for name, row in (("W26", b), ("W27", w), ("W28", boot)):
        c.passive(row, name)
    eq([b["schema"], b["scope"], b["forced_ready"], cap["physical"]],
       ["w26-pool-cold/v1", "two-loader-resets/normal-cold/pre-use-pool-initialization", False, False],
       "W26 scope")
    eq([w["schema"], w["scope"]], ["w27-secondary-cold/v1",
       "two-fresh-checked-resets/passive-secondary-public-edges"], "W27 scope")
    eq([boot["schema"], boot["scope"]], ["w28-pool-setup/v1",
       "cold-pool-setup/actual-registers-and-worker-progress"], "W28 scope")
    if "forced_ready" in boot:
        eq(boot["forced_ready"], False, "W28 forced_ready")
    eq([i.boot26.sha256, cap["boot"], w["previous"]], [c.BOOT26_SHA] * 3, "W26 BOOT links")
    digest(b["pair"], "W26 pair label")
    eq(cap["pair"], b["pair"], "W26 CAPACITY pair link")
    eq([boot["previous"], boot["pair"], leaf["pair"], pair["build"]["parent"], w["pair"]],
       [i.boot27.sha256, i.pair.sha256, i.pair.sha256, c.PAIR27_SHA, c.PAIR27_SHA],
       "W28 previous BOOT and PAIR links")
    eq(b["sites"], c.S26, "W26 named sites")
    eq(w["sites"], c.S27, "W27 named sites")
    digest(w["caller_evidence"], "W27 caller evidence label")
    for doc in (b, cap, w, boot):
        shape(doc["cohorts"], SIDE_KEYS, doc.get("schema", "CAPACITY") + " sides")
    shape(b["initializer"], SIDE_KEYS, "W26 initializer sides")
    full = {s: c.full_cohort(b["cohorts"][s], "W26." + s) for s in c.SIDES}
    neutral = {s: c.neutral_initializer(b["initializer"][s], s) for s in c.SIDES}
    eq(full["parent"], full["child"], "W26 full non-image cohort parity")
    eq(neutral["parent"], neutral["child"], "W26 implementation-neutral initializer parity")
    inherited, builder = full["child"], b["initializer"]["child"]
    limit = cap["cohorts"]["child"]
    for side in c.SIDES:
        shape(cap["cohorts"][side], "reads samples", "W26 CAPACITY." + side)
        eq({"cell": cap["cell"], **cap["cohorts"][side]}, c.CAP, "W26 capacity observations")
    # Accept only a reproduced compact digest, not a pinned label as a fallback.
    # The two projections differ only in whether the separately published cell is included.
    caps = {normalized(limit): "limit row", normalized({"cell": cap["cell"], **limit}): "cell and limit row"}
    cap_label = digest(w["cohorts"]["child"]["capacity"], "W27 capacity label")
    require(cap_label in caps, "W26 capacity compact hash not reproduced")
    links = {"builder": normalized(builder), "capacity": cap_label}
    cohort_hash = normalized(inherited)
    effects = [inherited["allocated_id_count"], inherited["descriptor_count"], inherited["parked_samples"][-1]]
    for side in c.SIDES:
        row, now = w["cohorts"][side], boot["cohorts"][side]
        at = "W28 cold." + side
        c.pre_image(row["pre"], "W27." + side)
        c.pre_image(now["pre"], at)
        eq(row["inherited_cohort"], cohort_hash, "W27 inherited cohort hash")
        eq(now["inherited"], cohort_hash, at + ": inherited cohort hash")
        for key, value in links.items():
            eq([row[key], now[key]], [value, value], at + ": W26 " + key + " hash")
        for use, where in ((row, "W27." + side), (now, at)):
            eq([use[k] for k in ("allocated_ids", "descriptor_effects", "park")], effects,
               where + ": allocator effects or park")
        eq(row["first"], c.FIRST27, "W27 first public caller PC/RA")
        eq(row["visits"], c.VISITS27, "W27 named secondary coverage")
        eq(now["secondary_visits"], row["visits"], at + ": named secondary coverage")
        eq(now["terminal_pcs"], inherited["terminal_pcs"], at + ": terminal PCs")
        eq(now["limit"], cap["cohorts"][side], at + ": capacity reads and samples")
        eq(now["initializer"], builder, at + ": ordered initializer observation")
    eq(w["cohorts"]["parent"]["pre"], b["cohorts"]["child"]["pre"], "W27 cold parent lineage")
    direct = w["cohorts"]["child"]["pre"]
    eq(boot["cohorts"]["parent"]["pre"], direct, "W28 direct cold parent lineage")
    eq([pair["build"]["parent_code"], direct["code"]["sha256"]], [c.CODE27_SHA] * 2, "W28 direct parent CODE")
    build = pair["build"]
    digest(build["parent_data"], "W28 direct parent raw DATA label")
    digest(build["source_lock"], "W28 source lock label")
    prior_loader = "W27 PAIR file not available; W27 BOOT link checked"
    if i.pair27 is not None:
        old = i.pair27.obj
        eq(i.pair27.sha256, w["pair"], "W27 PAIR file binding")
        eq([old["build"]["parent"], old["build"]["parent_code"]],
           [b["pair"], w["cohorts"]["parent"]["pre"]["code"]["sha256"]], "W27 direct build lineage")
        eq([build["parent_data"], build["source_lock"]],
           [old["build"]["data"], old["build"]["source_lock"]], "W27 raw DATA/source-lock labels")
        c.loader(old, direct, "W27 loader")
        for k in ("binary", "kernel_source"):
            eq(pair["loader"][k], old["loader"][k], "W27/W28 loader " + k)
        eq([pair["loader"]["rows"]["parent"][k] for k in ("code", "data")],
           [old["loader"]["rows"]["parent"][k] for k in ("code", "data")], "shared older loader input pair")
        prior_loader = "W27 PAIR, candidate, raw DATA label and loader pins matched"
    loader = c.loader(pair, boot["cohorts"]["child"]["pre"], "W28 loader")
    # The loader-test reference in PAIR is not the W28 cold parent.
    require(loader["loader_reference_code"] != direct["code"]["sha256"], "loader reference is not cold parent")
    return builder, {"normalized_w26_links": {"inherited": cohort_hash, **links},
                     "capacity_hash_projection": caps[cap_label], "capacity": {"cell": cap["cell"], **limit},
                     "allocated_ids_per_reset": effects[0], "descriptor_effects_per_reset": effects[1],
                     "park": effects[2], "terminal_pcs": inherited["terminal_pcs"],
                     "w26_hart2_startup_worker_entries": inherited["site_counts_per_hart"]["2"]["worker"],
                     "w26_outer_dispatch_visits": inherited["observed_sites"]["outer_dispatch"],
                     "named_secondary_noncaller_visits": sum(v for k, v in c.VISITS27.items() if not k.startswith("caller-")),
                     "w27_first_caller_entries": w["cohorts"]["child"]["first"],
                     "loader": loader | {"direct_cold_parent_code": direct["code"]["sha256"], "prior": prior_loader}}


def sext(n, bits):
    return (n ^ (1 << (bits - 1))) - (1 << (bits - 1))


@dataclass(frozen=True)
class Code:
    data: bytes

    def part(self, pc, size):
        uint(pc, 32, "CODE PC")
        off = pc - BASE
        require(pc % 2 == 0 and 0 <= off <= off + size <= len(self.data), "CODE extent/alignment")
        return self.data[off:off + size]

    def insn(self, pc):
        h = int.from_bytes(self.part(pc, 2), "little")
        if h & 3 != 3:
            return h, 2
        require(h & 0x1f != 0x1f, "unsupported instruction length")
        return int.from_bytes(self.part(pc, 4), "little"), 4

    def instructions(self, start, end):
        while start < end:
            word, size = self.insn(start)
            require(start + size <= end, "instruction crosses measured extent")
            yield start, word, size
            start += size


def jump(pc, word, size):
    """Return (rd, destination) for an immediate RV32 JAL, C.JAL or C.J."""
    if size == 4 and word & 0x7f == 0x6f:
        imm = ((word >> 31) << 20 | ((word >> 12) & 0xff) << 12 |
               ((word >> 20) & 1) << 11 | ((word >> 21) & 0x3ff) << 1)
        return (word >> 7) & 31, (pc + sext(imm, 21)) & 0xffffffff
    tag = word & 0xe003
    if size == 2 and tag in (0x2001, 0xa001):
        imm = (((word >> 12) & 1) << 11 | ((word >> 11) & 1) << 4 |
               ((word >> 9) & 3) << 8 | ((word >> 8) & 1) << 10 |
               ((word >> 7) & 1) << 6 | ((word >> 6) & 1) << 7 |
               ((word >> 3) & 7) << 1 | ((word >> 2) & 1) << 5)
        return int(tag == 0x2001), (pc + sext(imm, 12)) & 0xffffffff
    return None


def edges(code, start, end):
    """Static direct edges, including an adjacent AUIPC/LUI + JALR pair."""
    previous = None
    for pc, word, size in code.instructions(start, end):
        edge = jump(pc, word, size)
        if edge is None and size == 4 and word & 0x707f == 0x67 and previous:
            p, w, n = previous
            reg, op = (w >> 7) & 31, w & 0x7f
            if n == 4 and reg != 0 and reg == (word >> 15) & 31 and op in (0x17, 0x37):
                base = (w & 0xfffff000) + (p if op == 0x17 else 0)
                edge = (word >> 7) & 31, (base + sext(word >> 20, 12)) & 0xfffffffe
        if edge is not None:
            yield pc, pc + size, *edge
        previous = pc, word, size


def store(word, size):
    """Decode (width, base register, source register, displacement)."""
    if size == 4 and word & 0x7f == 0x23:
        kind = (word >> 12) & 7
        if kind in (1, 2):
            off = sext((word >> 25) << 5 | ((word >> 7) & 31), 12)
            return 1 << kind, (word >> 15) & 31, (word >> 20) & 31, off
    if size == 2 and word & 0xe003 == 0xc000:  # C.SW
        off = ((word >> 10) & 7) << 3 | ((word >> 6) & 1) << 2 | ((word >> 5) & 1) << 6
        return 4, 8 + ((word >> 7) & 7), 8 + ((word >> 2) & 7), off
    if size == 2 and word & 0xe003 == 0xc002:  # C.SWSP
        return 4, 2, (word >> 2) & 31, (((word >> 9) & 15) << 2 | ((word >> 7) & 3) << 6)
    return None


def data_store_sites(code, start, end):
    # The receipts cover pool/SRAM data, not spills into SP-relative frames.
    return [pc for pc, w, n in code.instructions(start, end)
            if (decoded := store(w, n)) is not None and decoded[1] != 2]


@dataclass(frozen=True)
class Route:
    name: str
    entry: int
    link: int
    site: int
    join: int
    native_stores: list
    source_stores: list


def check_code(i):
    pair, boot = i.pair.obj, i.boot28.obj
    build = pair["build"]
    images = {s: Code(i.code[s]) for s in c.SIDES}
    for side, image in images.items():
        eq(len(image.data), CODE_BYTES, side + ": full CODE extent")
        eq(sha(image.data), boot["cohorts"][side]["pre"]["code"]["sha256"], side + ": local CODE SHA")
    p, q = images["parent"], images["child"]
    eq(build["code"], W28_CODE, "W28 canonical CODE identity")
    # The loader's parent row is the unchanged shipping comparator, not the cold parent.
    eq(sha(i.code["selected"]), pair["loader"]["rows"]["parent"]["copied"], "selected shipping CODE SHA")
    shape(build["sections"], " ".join(SECTIONS), "W28 CODE sections")
    differences = {}
    for name, (pc, n) in SECTIONS.items():
        data = q.part(pc, n)
        eq(build["sections"][name], {"pc": pc, "bytes": n, "sha256": sha(data)}, name + ": CODE section binding")
        differences[name] = sum(a != b for a, b in zip(p.part(pc, n), data))
        if name in (".setup_leaf", ".setup_builder"):
            for side, code in images.items():
                eq(sha(code.part(pc, n)), build["stationary"][side]["bodies"][name],
                   side + ": full stationary body " + name)
    changed = sum(a != b for a, b in zip(p.data, q.data))
    eq([changed, build["different_code_bytes"], sum(differences.values())], [998] * 3,
       "CODE differences must be confined to the four sections")
    eq(differences[".setup_leaf"] + differences[".setup_builder"], 24, "stationary differing CODE bytes")
    shape(build["paths"], " ".join(PATHS), "W28 detours")
    routes = {}
    for phase, (name, site, join) in PATHS.items():
        c_name = "w28_" + name
        eq(build["paths"][phase], {"callee": c_name, "site": site, "join": join}, phase + ": PAIR path")
        def extent(symbol, section):
            obs = build["symbols"][symbol]
            shape(obs, "pc bytes", symbol)
            start, count = uint(obs["pc"], 32, symbol), uint(obs["bytes"], 32, symbol)
            lo, n = SECTIONS[section]
            require(lo <= start < start + count <= lo + n, symbol + ": section extent")
            return start, start + count
        entry, end = extent(c_name, ".setup_text")
        lo, hi = extent("w28_" + phase + "_route", ".setup_routes")
        eq(jump(site, *q.insn(site)), (0, lo), phase + ": stationary detour JAL")
        flow = list(edges(q, lo, hi))
        links = [link for _, link, rd, dst in flow if rd == 1 and dst == entry]
        vector(links, 1, phase + ": linked C call")
        require(any(rd == 0 and dst == join for _, _, rd, dst in flow), phase + ": jump back to native join")
        native_start = c.BUILDER if phase == "boot" else site
        routes[phase] = Route(name, entry, links[0], site, join,
                              data_store_sites(p, native_start, join), data_store_sites(q, entry, end))
    for side in c.SIDES:
        require(images[side].insn(c.STAND_RET) in ((0x8082, 2), (0x8067, 4)), side + ": standalone native return")
    return images, routes, {"sections": {k: n for k, (_, n) in SECTIONS.items()},
                            "changed_bytes_by_section": differences, "different_bytes": changed,
                            "stationary_different_bytes": 24}


def regs32(values, at):
    for r in vector(values, 32, at):
        uint(r, 32, at)
    eq(values[0], 0, at + ": x0")
    return values


def cold(build, receipt, captures, routes, images):
    stages, result = {}, {}
    fields = [mark[1:] for mark in build["sequence"] if mark[0] == "store"]
    eq([role for role, _, _ in fields], [r for p in COLD_PHASES for r in PHASE_ROLES[p]], "initializer store chronology")
    phase_of = {role: phase for phase, roles in PHASE_ROLES.items() for role in roles}
    shape(receipt["phases"], SIDE_KEYS, "W28 phases")
    if captures is not None:
        eq(captures.sha256, receipt["register_capture"], "full register capture file SHA")
        shape(captures.obj, SIDE_KEYS, "full register capture sides")
        eq(captures.obj["parent"], captures.obj["child"], "measured cold GPR vectors match at the checkpoints")
    digest(receipt["register_capture"], "W28 cold register capture reference")
    for side, image in images.items():
        at = "W28 phases." + side
        row = receipt["phases"][side]
        shape(row, "calls stages standalone stores", at)
        expect = [[phase, routes[phase].name, routes[phase].entry, routes[phase].link] for phase in COLD_PHASES]
        eq(row["calls"], expect if side == "child" else [], at + ": actual C entries and links")
        eq(row["standalone"], 0, at + ": cold standalone entries")
        if captures is not None:
            shape(captures.obj[side], " ".join(COLD_PHASES), at + ": capture phases")
        shape(row["stages"], " ".join(COLD_PHASES), at + ": stages")
        for phase in COLD_PHASES:
            stage = row["stages"][phase]
            shape(stage, "before after", at + ": " + phase)
            if captures is not None:
                shape(captures.obj[side][phase], "before after", at + ": register capture")
            for cut in ("before", "after"):
                mark = stage[cut]
                shape(mark, "gpr ra sp", at + ": stage " + cut)
                digest(mark["gpr"], at + ": GPR")
                ra = {"small_ptr": c.GETTERS[0][1], "small_clear": c.GETTERS[0][1],
                      "regular_ptr": c.GETTERS[1][1]}.get(phase, c.PUBLIC[0][-1])
                sp = c.GETTERS[0][2] + (16 if phase == "boot" and cut == "before" else 0)
                eq([mark["ra"], mark["sp"]], [ra, sp], at + ": stage RA/SP")
                if captures is not None:
                    r = regs32(captures.obj[side][phase][cut], at + ": capture")
                    eq([sha(struct.pack("<32I", *r)), r[1], r[2], r[3]],
                       [mark["gpr"], ra, sp, COLD_GP], at + ": actual register vector to stage binding")
            if phase in ("small_ptr", "small_clear", "regular_ptr"):
                eq(stage["before"], stage["after"], at + ": store-only phase register parity")
        stages[side] = row["stages"]
        by_phase = {name: [] for name in COLD_PHASES}
        for obs, (role, width, value) in zip(vector(row["stores"], len(fields), at), fields):
            shape(obs, "cell instruction pc phase value width", at + ": store")
            where = at + "." + role
            phase = phase_of[role]
            offset = c.DESC_ADDR[role] if role in c.DESC_ADDR else c.FIXED[role][0]
            cell = COLD_GP + offset if offset < 0x1000 else offset
            eq([obs[k] for k in ("phase", "cell", "width", "value")], [phase, cell, width, value],
               where + ": ordered cell/width/value")
            pc = obs["pc"]
            word, n = image.insn(pc)
            eq(obs["instruction"], word, where + ": actual instruction encoding")
            decoded = store(word, n)
            require(decoded is not None and decoded[0] == width, where + ": decoded SH/SW width")
            _, base, src, disp = decoded
            if side == "parent" and offset < 0x1000:
                eq((base, disp), (3, offset), where + ": native GP-relative cell")
            require(src != 0 or value == 0, where + ": nonzero/symbolic value from x0")
            by_phase[phase].append(pc)
        for phase in COLD_PHASES:
            path = routes[phase]
            eq(by_phase[phase], path.native_stores if side == "parent" else path.source_stores,
               at + "." + phase + ": actual ordered data-store PCs")
        for role, loop in build["loops"].items():
            for pc in loop["store_pcs"]:
                decoded = store(*image.insn(pc))
                require(decoded is not None and decoded[0] == 2, at + "." + role + ": inherited SH site")
        result[side] = {"fixed_stores": len(row["stores"]), "C_calls": len(row["calls"]),
                        "cold_descriptor_helper_visits": sum(call[1] == "descriptors" for call in row["calls"]),
                        "standalone_entries": row["standalone"]}
    eq(stages["parent"], stages["child"], "W28 observed checkpoint GPR digests/RA/SP match")
    fills = {k: {key: build["loops"][k][key] for key in ("halfwords", "contents", "ordered")} for k in c.LOOPS}
    total = sum(f["halfwords"] for f in fills.values()) + len(fields)
    eq(total, c.POOL_STORES, "summarized pool-data store total")
    return {"cohorts": result, "pool_data_stores_per_reset_from_observations": total, "fills": fills,
            "wait_entries": build["wait_entries"], "resident_reads": build["resident_reads"],
            "pointer_stores_equal_to_getters": ["8a", "12", "1d"],
            "builder_public_entry_and_resumption": build["public"],
            "register_checkpoints": "full vectors and digests" if captures else "receipt GPR digests plus recorded SP/RA"}


PARK_FIELDS = {"park_call", "park_entry", "park_link_visits"}
WORKER_FIELDS = set("before_first_park_blocks caller end entry first_park first_pcs hart last_owner_pc "
                    "original_link_visits outgoing owner owner_instruction_visits owner_stream park_visits "
                    "pc_counts pending registration_observed terminal_pc".split())


def park_extension(obs, image, first, owner_ra, tail, at):
    present = PARK_FIELDS & obs.keys()
    if not present:
        return {"status": "inner park call/entry arrays not supplied"}, None
    eq(sorted(present), sorted(PARK_FIELDS), at + ": complete park extension")
    calls = vector(obs["park_call"], 2, at + ": park call issues")
    entries = vector(obs["park_entry"], 2, at + ": park target arrivals")
    for index, (call, entry) in enumerate(zip(calls, entries)):
        pc, word, dst, link, sp = vector(call, 5, at + ": park_call row")
        jalr, n = image.insn(pc)
        auipc_pc = pc - 4
        auipc, m = image.insn(auipc_pc)
        eq([word, n, link], [jalr, 4, pc + 4], at + ": park call bytes and link")
        require(m == 4 and auipc & 0x7f == 0x17 and (auipc >> 7) & 31 == 1,
                at + ": park call AUIPC ra")
        require(jalr & 0x707f == 0x67 and ((jalr >> 7) & 31, (jalr >> 15) & 31) == (1, 1),
                at + ": park call JALR ra, imm(ra)")
        # AUIPC uses its own PC; JALR clears bit zero after the RV32 add.
        base = auipc_pc + sext(auipc & 0xfffff000, 32)
        target = (base + sext(jalr >> 20, 12)) & 0xfffffffe
        eq(dst, target, at + ": park call AUIPC/JALR target")
        image.part(dst, 2)
        uint(sp, 32, at + ": park call SP")
        require(link not in (owner_ra, tail["link"]), at + ": confused inner and outer links")
        eq(vector(entry, 4, at + ": park_entry row"), [target, link, sp, index],
           at + ": park arrival-to-issue binding")
    eq(entries[0][:3], first[:3], at + ": first measured park target/RA/SP")
    visits = vector(obs["park_link_visits"], 1, at + ": inner park link visit count")
    visit = vector(visits[0], 3, at + ": park_link_visits row")
    for val in visit:
        uint(val, 32, at + ": inner park link visit")
    # The visit records PC/RA/SP, not an issue index or a public return.
    require(any(visit == [link, link, sp] for _, _, _, link, sp in calls),
            at + ": inner park link visit PC/RA/SP")
    return {"status": "decoded park calls, confirmed target arrivals and observed inner link visit",
            "call_observations": len(calls), "arrival_observations": len(entries),
            "observed_link_pc": visit[0], "link_resumptions": len(visits)}, (calls, entries, visits)


def worker(obs, image, first27, terminal, at):
    hart, _, owner, caller_ra = first27
    require(type(obs) is dict and set(obs) - PARK_FIELDS == WORKER_FIELDS, at + ": worker keys")
    eq([obs["hart"], obs["owner"], obs["terminal_pc"]], [hart, owner, terminal], at + ": owner/terminal identity")
    end = uint(obs["end"], 32, at)
    require(end > owner, at + ": owner extent")
    image.part(owner, end - owner)
    counts = {}
    require(type(obs["pc_counts"]) is list, at + ": pc_counts")
    for pc, count in (vector(row, 2, at + ": pc_counts row") for row in obs["pc_counts"]):
        require(owner <= uint(pc, 32, at) < end and pc not in counts, at + ": owner PC count locus")
        require(uint(count, 32, at) > 0, at + ": empty PC count")
        image.insn(pc)
        counts[pc] = count
    eq([obs["owner_instruction_visits"], counts.get(owner)], [sum(counts.values()), 1], at + ": owner counts")
    digest(obs["owner_stream"], at + ": owner stream digest")
    pcs = obs["first_pcs"]
    require(type(pcs) is list and bool(pcs) and pcs[0] == owner, at + ": owner first PCs")
    for pc in pcs:
        uint(pc, 32, at + ": first owner PC")
    require(all(counts.get(pc, 0) >= n for pc, n in Counter(pcs).items()), at + ": first PCs versus counts")
    site, word, sp = vector(vector(obs["caller"], 1, at + ": caller")[0], 3, at)
    eq(image.insn(site), (word, 4), at + ": caller JAL word")
    eq(jump(site, word, 4), (1, owner), at + ": caller JAL destination")
    eq(site + 4, caller_ra, at + ": original caller link")
    uint(sp, 32, at + ": caller SP")
    eq(obs["entry"], [[owner, caller_ra, sp]], at + ": measured owner entry PC/RA/SP")
    tail = vector(obs["outgoing"], 1, at + ": outgoing")[0]
    shape(tail, "arrivals first_ordinal issued link link_visits pc rd sp target word", at + ": outgoing")
    pc = tail["pc"]
    eq(image.insn(pc), (tail["word"], 4), at + ": outgoing JAL word")
    eq(jump(pc, tail["word"], 4), (0, tail["target"]), at + ": outgoing JAL x0 target")
    image.part(tail["target"], 2)
    eq([tail["rd"], tail["link"], obs["last_owner_pc"]], [0, pc + 4, pc], at + ": outgoing edge identity")
    require(not owner <= tail["target"] < end, at + ": outgoing target still in owner")
    eq(tail["arrivals"], 1, at + ": confirmed target arrival")
    require(tail["arrivals"] <= uint(tail["issued"], 32, at) <= counts.get(pc, 0), at + ": outgoing issues versus arrivals")
    ord_ = uint(tail["first_ordinal"], 32, at)
    require(0 < ord_ <= obs["owner_instruction_visits"], at + ": outgoing issue ordinal")
    uint(tail["sp"], 32, at + ": tail SP")
    first = vector(vector(obs["first_park"], 1, at + ": first park")[0], 5, at)
    eq([first[0], first[3], first[4]], [terminal, ord_, pc], at + ": terminal park correlated with outgoing edge")
    for val in first[1:3]:
        uint(val, 32, at + ": terminal RA/SP")
    require(first[1] not in (caller_ra, tail["link"]) and first[1] % 2 == 0, at + ": terminal park RA is not a source resumption")
    image.part(first[1], 2)
    require(uint(obs["park_visits"], 32, at) >= 1 and uint(obs["before_first_park_blocks"], 32, at) > 0,
            at + ": park observation missing")
    eq([obs["original_link_visits"], tail["link_visits"], obs["pending"], obs["registration_observed"]],
       [[], 0, None, False], at + ": resumption, pending or registration observation")
    eq([counts.get(caller_ra, 0), counts.get(tail["link"], 0)], [0, 0], at + ": no link visits in owner counts")
    extra, associations = park_extension(obs, image, first, caller_ra, tail, at)
    return {"caller_pc": site, "owner": owner, "original_caller_link": caller_ra,
            "owner_entries": len(obs["entry"]), "tail_site": pc, "tail_target": tail["target"],
            "tail_issues": tail["issued"], "tail_arrivals": tail["arrivals"], "tail_fallthrough_visits": tail["link_visits"],
            "original_caller_link_visits": len(obs["original_link_visits"]),
            "first_terminal_park_pc": first[0], "terminal_park_ra": first[1], "terminal_park_sp": first[2],
            "park_visits": obs["park_visits"], "inner_park": extra,
            "registration": "not observed", "external_delivery": "not observed"}, associations


def workers(receipt, boot27, images):
    rows = receipt["workers"]
    shape(rows, SIDE_KEYS, "W28 worker sides")
    out, ties = {}, {}
    for side in c.SIDES:
        shape(rows[side], "3 5", "W28." + side + " worker harts")
        out[side], ties[side] = {}, {}
        for first in boot27["cohorts"][side]["first"]:
            hart = str(first[0])
            out[side][hart], ties[side][hart] = worker(rows[side][hart], images[side], first,
                receipt["cohorts"][side]["terminal_pcs"][hart], "W28 worker " + side + "/" + hart)
    for hart in ("3", "5"):
        p, q = (rows[s][hart] for s in c.SIDES)
        eq({k: p[k] for k in WORKER_FIELDS}, {k: q[k] for k in WORKER_FIELDS}, "W28 worker " + hart + " cold park parity")
        if ties["parent"][hart] is not None and ties["child"][hart] is not None:
            eq(ties["parent"][hart], ties["child"][hart], "W28 worker " + hart + " measured inner park parity")
    return out


def seed_ram(seed, mode):
    # This is a fixture-memory oracle, not reconstruction of target cold RAM.
    # Its inferred layout is checked against the independently recorded initial SHA.
    buf = bytearray((17 * j + 31 * seed) & 255 for j in range(RAM_SIZE))
    for j, (cell, _, value) in enumerate(DESC_DATA):
        if mode == "equal" or (mode == "mixed" and j % 2 == 0):
            struct.pack_into("<I", buf, cell - RAM_BASE, value)
    return buf


def leaf_memory(buf, events):
    b = bytearray(buf)
    for _, cell, _, value in events:
        struct.pack_into("<I", b, cell - RAM_BASE, value)
    return sha(b), [struct.unpack_from("<I", b, cell - RAM_BASE)[0] for cell, _, _ in DESC_DATA]


def leaf_cases(leaf, route, images):
    eq([leaf["physical"], leaf["modeled_callees"], leaf["standalone"]], [False, [], c.STAND], "LEAF fixture scope")
    eq(leaf["scope"], "Only ordinary guest callers of an unused SRAM descriptor table; no hardware or lock acquisition.",
       "LEAF receipt scope")
    eq(sorted(leaf["cases"]), sorted(CASES), "LEAF full fixture keys")
    prefixes = {f"{key}/{n}" for key in CASES if key.endswith(":1") for n in range(8)}
    eq(sorted(leaf["prefixes"]), sorted(prefixes), "LEAF proper prefix keys")
    exemplar = {}
    for side, sites in (("parent", route.native_stores), ("child", route.source_stores)):
        vector(sites, 8, "LEAF " + side + " data-store sites")
        exemplar[side] = [[pc, *data] for pc, data in zip(sites, DESC_DATA)]
        for pc in sites:
            decoded = store(*images[side].insn(pc))
            require(decoded is not None and decoded[0] == 4, "LEAF actual SW width")
    total = 0
    for key, case in leaf["cases"].items():
        seed, mode, count = key.split(":")
        n = int(count)
        total += n
        buf = seed_ram(int(seed), mode)
        before = sha(buf)
        shape(case, SIDE_KEYS, "LEAF " + key)
        for side in c.SIDES:
            at = "LEAF " + key + "/" + side
            row = case[side]
            shape(row, "after before entries events halt joins program returns source stack_depth words", at)
            digest(row["program"], at + ": program SHA")
            eq([row["before"], row["halt"]], [before, None], at + ": initial SRAM and full-run halt")
            eq(row["source"], [[route.entry, route.link]] * n if side == "child" else [], at + ": actual standalone C call link")
            eq(row["stack_depth"], 64 if side == "child" else 0, at + ": measured stack depth")
            eq(row["events"], exemplar[side] * n, at + ": ordered actual standalone stores")
            after, words = leaf_memory(buf, row["events"])
            eq([row["after"], row["words"]], [after, words], at + ": final entire SRAM digest and words")
            for j, (ent, join, ret) in enumerate(zip(*(vector(row[k], n, at + "." + k)
                                                for k in ("entries", "joins", "returns"))), 1):
                start, joined = regs32(ent, at + ": entry"), regs32(join, at + ": join")
                ra = start[1]
                require(ra != 0 and ra % 2 == 0 and not BASE <= ra < BASE + CODE_BYTES,
                        at + ": fixture caller link must be outside CODE")
                expected = start.copy()
                expected[11:16] = [28, 29, 19, 20, c.DESC_ADDR["regular-put-selector"]]
                eq(joined, expected, at + ": complete native join registers")
                shape(ret, "link ram registers stores", at + ": measured return")
                eq(ret, {"link": ra, "ram": leaf_memory(buf, row["events"][:8*j])[0],
                         "registers": joined, "stores": 8*j}, at + ": actual caller resumption")
        for field in ("before", "after", "entries", "joins", "returns", "words", "program"):
            eq(case["parent"][field], case["child"][field], "LEAF " + key + ": parent/child " + field)
        if n == 1:
            for cut in range(8):
                pair = leaf["prefixes"][f"{key}/{cut}"]
                shape(pair, SIDE_KEYS, "LEAF prefix sides")
                for side in c.SIDES:
                    at = f"LEAF prefix {key}/{cut}/{side}"
                    full, prefix = case[side], pair[side]
                    shape(prefix, "after before events halt program words", at)
                    # The halt is at the next store, before its execution,
                    # even when its value already equals the seeded word.
                    written = full["events"][:cut]
                    after, words = leaf_memory(buf, written)
                    eq(prefix, {"before": full["before"], "after": after, "events": written,
                                "halt": full["events"][cut][:3], "program": full["program"], "words": words},
                       at + ": not a proper same-input pre-store prefix")
    return {"independent_fixtures": len(CASES), "public_returns_per_image": total,
            "proper_prefixes": len(prefixes), "words_stored_per_return": 8,
            "full_sram_bytes_per_fixture": RAM_SIZE, "stack_depth_bytes": {"parent": 0, "child": 64},
            "scope": "standalone logical-SRAM ordinary callers only; not a cold reach observation"}


def verify(i):
    builder, history = reconcile(i)
    images, routes, layout = check_code(i)
    boot = i.boot28.obj
    return {"status": "verified scoped file observations", "physical": False,
            "history": history, "code": layout,
            "cold": cold(builder, boot, i.registers, routes, images),
            "workers": workers(boot, i.boot27.obj, images),
            "standalone": leaf_cases(i.leaf.obj, routes["stand"], images),
            "descriptor_contexts": {k: {"detour_pc": routes[k].site, "c_entry": routes[k].entry,
                                        "c_link": routes[k].link, "native_join": routes[k].join}
                                    for k in ("boot", "stand")},
            "limits": ["Cold fill contents/order and inherited effects compare observation summaries, not raw per-store replay.",
                       "Fixed-store cells/values are measured; encoded stores and widths are checked. Getter aliases are not pointer literals.",
                       "The software limit is scoped to the observed reads, not the fill-loop bound or hardware capacity.",
                       "The caller JAL, owner entry, tail-target arrival and terminal park are distinct from return or secondary dispatch.",
                       "Non-visits apply to named sites and the observed interval only; no claim about future resumption.",
                       "No device execution, queue admission, external delivery, or production qualification by this verifier."]}


def check():
    """Load the canonical receipts and CODE from the ACTUAL.md environment."""
    report = verify(read_inputs())
    require(len(c.canon(report)) < 12 * 1024, "report exceeds ACTUAL.md size limit")
    return report


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True, indent=2))
