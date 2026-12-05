"""Read-only reconciliation of scoped CPU observations. No collector or target I/O."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import sys
from dataclasses import dataclass


class Invalid(ValueError):
    pass


def require(ok, at):
    if not ok:
        raise Invalid(at)


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def eq(got, expected, at):
    # Python equality alone treats True, 1 and 1.0 as interchangeable.
    require(canon(got) == canon(expected), at)


def shape(obj, keys, at):
    require(type(obj) is dict and set(obj) == set(keys.split()), at + ": keys")


def vector(obj, n, at):
    require(type(obj) is list and len(obj) == n, at + ": length/type")
    return obj


def uint(value, bits, at):
    require(type(value) is int and 0 <= value < 1 << bits, at + ": unsigned integer")
    return value


def digest(value, at):
    require(type(value) is str and len(value) == 64 and
            all(c in "0123456789abcdef" for c in value), at + ": SHA-256")
    return value


def bounded_file(path, limit):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, "not a bounded regular file")
        data = f.read(limit + 1)
    require(len(data) <= limit, "input exceeds bound")
    return data


@dataclass(frozen=True)
class Document:
    obj: dict
    sha256: str

    @classmethod
    def parse(cls, data):
        def unique(pairs):
            out = {}
            for k, v in pairs:
                require(k not in out, "duplicate JSON key: " + k)
                out[k] = v
            return out

        def bad_constant(_):
            raise Invalid("non-finite JSON number")

        obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_constant)
        require(type(obj) is dict, "JSON root is not an object")
        return cls(obj, sha(data))

    @classmethod
    def read(cls, path, limit=512 * 1024):
        return cls.parse(bounded_file(path, limit))


# s2:s3: the two W26 resets share this whole non-image cohort, not just the counts.
SIDES = ("parent", "child")
HARTS = tuple(map(str, range(8)))
PARK = {"admission": 0, "parked": [1] * 8}
CAP_CELL = 1049627584
CAP_PC = 2214948922
CAP = {"cell": CAP_CELL, "reads": [{"count": 2048, "hart": 0, "pc": CAP_PC, "value": 28672}],
       "samples": dict.fromkeys("builder_entry builder_return parked published".split(), 28672)}
S26 = {
    "gate_core2_idle": 2214877604, "gate_core2_idle_site": 2214653158,
    "gate_core2_outer": 2214877304, "gate_core2_outer_site": 2214653122,
    "gate_core2_startup": 2214876996, "gate_core2_startup_site": 2214653054,
    "hart2_entry": 2214653450, "hart_id_leaf": 2214609426,
    "id_return_epilogue": 2214611972, "id_return_patch": 2214611882,
    "id_return_public": 2214611862, "id_return_window": {"base": 2214956032, "bytes": 1024},
    "native_acquire": 2214618292, "native_release": 2214618396,
    "original_publish": 2214654388, "original_writer": 2214654442,
    "outer_c": 2214955028, "outer_dispatch": 2214955008, "rx_service": 2214632868,
    "source_publish": 2214949376, "source_writer": 2214949888, "worker": 2214653000,
}
PASSIVE_H2 = "hart2_entry worker gate_core2_startup_site gate_core2_startup".split()


def pre_image(obj, at):
    shape(obj, "code runtime_data", at)
    for name, base, size in (("code", 0x84000000, 1099244), ("runtime_data", 0x3e900000, 25728)):
        row = obj[name]
        shape(row, "base bytes sha256", at + "." + name)
        eq([row["base"], row["bytes"]], [base, size], at + ": image extent")
        digest(row["sha256"], at + "." + name)


def full_cohort(row, at):
    shape(row, "allocated_id_count descriptor_count descriptor_events first_site_per_hart "
          "gate initializers l2 observed_sites parked_samples pop_port_trace pre "
          "site_counts_per_hart terminal_pcs", at)
    pre_image(row["pre"], at + ".pre")
    eq([row["allocated_id_count"], row["descriptor_count"]], [2048, 8192], at + ": effect totals")
    for k in ("descriptor_events", "l2", "pop_port_trace"):
        digest(row[k], at + "." + k)
    eq(row["parked_samples"], [PARK] * 5, at + ": parked samples")
    eq(row["terminal_pcs"], {h: 2214884574 if h == "0" else 2214854834 for h in HARTS},
       at + ": terminal PCs")
    per, first = {}, []
    for h in HARTS:
        counts = dict.fromkeys(S26, 0)
        events = ["hart_id_leaf"]
        counts[events[0]] = 264 if h == "0" else 195
        if h == "0":
            events += ["native_acquire", "native_release"]
            counts.update(native_acquire=7, native_release=7)
        if h == "2":
            events += PASSIVE_H2
            counts.update(dict.fromkeys(PASSIVE_H2, 1))
        first.extend([int(h), k, S26[k]] for k in events)
        per[h] = counts
    eq(row["first_site_per_hart"], first, at + ": first sites")
    eq(row["site_counts_per_hart"], per, at + ": per-hart visits")
    eq(row["observed_sites"], {k: sum(c[k] for c in per.values()) for k in S26}, at + ": total visits")
    for g, label in zip(vector(row["gate"], 3, at), ("public", "gate_call", "gate")):
        shape(g, "label pc ra sp", at + ".gate")
        eq(g["label"], label, at + ".gate.label")
        for k in ("pc", "ra", "sp"):
            uint(g[k], 32, at + ".gate." + k)
    roles = "fill anchors strided lookup lookup ids rx".split()
    for obs, role, nargs in zip(vector(row["initializers"], 7, at), roles, (3, 0, 0, 3, 3, 0, 0)):
        shape(obs, "args pc ra returned role sp", at + ".initializers")
        eq(obs["role"], role, at + ".initializers.role")
        for v in vector(obs["args"], nargs, at) + [obs[k] for k in ("pc", "ra", "sp", "returned")]:
            uint(v, 32, at + ".initializers")
    return {k: v for k, v in row.items() if k != "pre"}


# s1: fixed stores; s2: getter/wait, fill and public-entry/return observations.
DESC = (
    ("secondary-pop-selector", 0x3e901b9c, 28), ("secondary-pop-companion", 0x3e901ba0, 0),
    ("secondary-put-selector", 0x3e901ba8, 29), ("secondary-put-companion", 0x3e901bac, 0),
    ("regular-pop-selector", 0x3e901bb8, 19), ("regular-pop-companion", 0x3e901bbc, 0),
    ("regular-put-selector", 0x3e901bc4, 20), ("regular-put-companion", 0x3e901bc8, 0),
)
DESC_ADDR = {role: addr for role, addr, _ in DESC}
FIXED = {  # field: (absolute cell or GP-relative offset, native W27 PC interval)
    "secondary-pointer": (0x7e0, 0x84004eca, 0x84004ece),
    "secondary-consumer": (0x3e901ba4, 0x84004ee4, 0x84004eec),
    "secondary-producer": (0x7d8, 0x84004ee4, 0x84004eec),
    "regular-pointer": (0x7dc, 0x84004eee, 0x84004ef2),
    "last-pointer": (0x3e901bc0, 0x84004f34, 0x84004f44),
    "regular-consumer": (0x3e901bb4, 0x84004f34, 0x84004f44),
    "regular-producer": (0x7ec, 0x84004f34, 0x84004f44),
}
BUILDER, STAND, STAND_RET = 0x84004e76, 0x84004ccc, 0x84004d0c
PUBLIC = [["entry", 0, BUILDER, 0x84000170], ["returned", 0, 0x84000170, 0]]
GETTERS = [[0x8a, 0x84004eca, 2214731200], [0x12, 0x84004eee, 2214731200],
           [0x1d, 0x84004f2c, 2214731200]]
LOOPS = {  # count, saved RA, native rejoin, W26-parent store PC, W26-child store PC
    "small": (16384, 2214612682, 2214612702, 2214612690, 2214957708),
    "regular": (28672, 2214612718, 2214612738, 2214612726, 2214957708),
    "zero": (28672, 2214612758, 2214612776, 2214612766, 2214957740),
}
SOURCES = [{"loop": k, "count": n, "entry": pc, "link": link} for (k, (n, *_)), (pc, link)
           in zip(LOOPS.items(), ((2214957700, 2214957132), (2214957700, 2214957292),
                                  (2214957728, 2214957460)))]
RESIDENT = [[2214612746, False], [2214612758, True]]
CUTS = [0x84004ec6, 0x84004ece, 0x84004ede, 0x84004eec, 0x84004ef2, 0x84004f02,
        0x84004f28, 0x84004f44]
SUPPORT = (0x8405b000, 0x8405b800)
POOL_STORES = 73743


def chronology(loops):
    small, regular, zero = (["fill", k, v["halfwords"], v["ordered"]] for k, v in loops.items()
                            ) if list(loops) == list(LOOPS) else (
                                ["fill", k, loops[k]["halfwords"], loops[k]["ordered"]] for k in LOOPS)
    return [["store", role, 4, value] for role, _, value in DESC] + [
        ["getter", *GETTERS[0][:2]], ["store", "secondary-pointer", 4, "8a"], small,
        ["store", "secondary-consumer", 2, 0], ["store", "secondary-producer", 2, 0],
        ["getter", *GETTERS[1][:2]], ["store", "regular-pointer", 4, "12"], regular,
        ["resident", *RESIDENT[0]], ["wait", 100, RESIDENT[1][0]], ["resident", *RESIDENT[1]], zero,
        ["getter", *GETTERS[2][:2]], ["store", "last-pointer", 4, "1d"],
        ["store", "regular-consumer", 2, 0], ["store", "regular-producer", 2, 0],
    ]


def neutral_initializer(row, side):
    at = "W26 initializer." + side
    shape(row, "getters loops pointer_publications_match public reinit_public_entries "
          "rejoin_order resident_reads sequence sources wait_entries", at)
    eq(row["getters"], GETTERS, at + ": getters")
    eq(row["public"], PUBLIC, at + ": public")
    eq(row["resident_reads"], RESIDENT, at + ": resident")
    eq(row["rejoin_order"], list(LOOPS), at + ": rejoin order")
    eq([row["pointer_publications_match"], row["reinit_public_entries"], row["wait_entries"]],
       [True, 0, 1], at + ": pointer, standalone or wait")
    eq(row["sources"], [] if side == "parent" else SOURCES, at + ": source calls")
    shape(row["loops"], "small regular zero", at + ".loops")
    neutral = {}
    for k, (n, ra, rejoin, native, inherited) in LOOPS.items():
        v = row["loops"][k]
        shape(v, "halfwords ra rejoin sp store_pcs all_registers_matched contents ordered", at + "." + k)
        eq([v["halfwords"], v["ra"], v["rejoin"], v["sp"], v["store_pcs"], v["all_registers_matched"]],
           [n, ra, rejoin, GETTERS[0][2], [native if side == "parent" else inherited], True], at + "." + k)
        for field in ("contents", "ordered"):
            digest(v[field], at + "." + k + "." + field)
        neutral[k] = {field: value for field, value in v.items() if field != "store_pcs"}
    eq(row["sequence"], chronology(row["loops"]), at + ": 24-marker order")
    return {k: v for k, v in row.items() if k not in ("sources", "loops")} | {"loops": neutral}


# s4: exact named coverage. A caller entry is not a secondary operation or a return.
S27 = {"secondary_C": 2214959132, "secondary_pop": 2214612352,
       "secondary_put": 2214612238, "secondary_select": 2214959104}
for _label, _pcs in (
    ("caller", "8f6e a3f6 aedc b0a6 b432 b6ba b7e8 bd96 bea8 c284 cb0e e3fc"),
    ("edge", "8fae 9008 a58c b03e b100 b408 b4e0 b766 b894 bda2 beb4 c5ee c6d6 c6ee c7ec c90c ccce cd08 e680"),
):
    S27.update({f"{_label}-8400{x}": int("8400" + x, 16) for x in _pcs.split()})
FIRST27 = [[3, "caller-8400e3fc", 0x8400e3fc, 0x84000a6c],
           [5, "caller-8400cb0e", 0x8400cb0e, 0x8400e800]]
VISITS27 = dict.fromkeys(S27, 0) | {"caller-8400e3fc": 1, "caller-8400cb0e": 1}
BOOT26_SHA = "d9e94dc93bb03561e49fa47a862a1cb3c2d4bb93a5f716db8fb80febf59b69f6"
PAIR27_SHA = "383c7f15e0180b6d2f443a006e8fe09e595a773747313f91d84fee52ea7cc9a3"
CODE27_SHA = "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71"
LABEL27 = {
    "inherited_cohort": "d12d11ad10e11b6bc3b36f58d58eff12b18348d9fe80f3cffe23c10393d1e5d1",
    "builder": "25e8cb88c65388a7b3275d16be1e4a82bb0aec5aaa75aacffedf9667d46f9d6b",
    "capacity": "b316d4ebd3e607fd56141c53f1cdb90627e9d9e6b9063ca681aa5155fd22b5e4",
}


def passive(doc, at):
    eq([doc["physical"], doc["observer_writes"]], [False, False], at + ": scope")


REJECT = {"requests": 2, "result": -22, "checked_pair": False, "copied": None,
          "copies": 0, "published": False, "exposed": False, "io_reads": 0, "io_writes": 0,
          "module_pins": 0, "random_calls": 0}
FAIL = {k: v for k, v in REJECT.items() if k != "copied"}
OK = FAIL | {"result": 0, "checked_pair": True, "copies": 2, "published": True, "exposed": True,
             "io_reads": 19, "io_writes": 14, "module_pins": 1, "random_calls": 1}


def loader(pair, pre, at):
    load, build = pair["loader"], pair["build"]
    eq([pair["physical"], pair["production_selected"], load["production_selected"]],
       [False, False, False], at + ": non-production")
    for k in ("binary", "kernel_source"):
        digest(load[k], at + "." + k)
    rows = load["rows"]
    shape(rows, "parent candidate repeated mixed-code mixed-data corrupt-data-payload", at)
    for name, row in rows.items():
        w = at + "." + name
        shape(row, " ".join(FAIL) + " code data copied runtime_data", w)
        for k in ("code", "data", "copied", "runtime_data"):
            digest(row[k], w + "." + k)
        success = name in ("parent", "candidate", "repeated")
        eq({k: row[k] for k in FAIL}, OK if success else FAIL, w + ": result or side effects")
        if success:
            eq(row["copied"], row["code"], w + ": copied code identity")
    p, c = rows["parent"], rows["candidate"]
    eq(rows["repeated"], c, at + ": repeated publication")
    eq([c["code"], c["data"], c["runtime_data"]],
       [build["code"], build["data"], pre["runtime_data"]["sha256"]], at + ": candidate build/runtime")
    eq(c["code"], pre["code"]["sha256"], at + ": candidate cold code")
    require(p["code"] != c["code"] and p["data"] != c["data"], at + ": non-distinct mix inputs")
    mc, md, corrupt = (rows[k] for k in ("mixed-code", "mixed-data", "corrupt-data-payload"))
    eq([mc["code"], mc["data"], md["code"], md["data"]],
       [c["code"], p["data"], p["code"], c["data"]], at + ": mixed inputs")
    require(corrupt["code"] == c["code"] and corrupt["data"] not in (p["data"], c["data"]),
            at + ": corrupt payload identity")
    for r in (md, corrupt):
        eq([r["copied"], r["runtime_data"]], [mc["copied"], mc["runtime_data"]], at + ": refusal snapshots")
    eq(pair["mixed"], {"new-code-parent-data": FAIL, "parent-code-new-data": FAIL}, at + ": mixed summary")
    return {"checked_candidate_copied_and_published": True, "repeat_matched": True,
            "rejected_without_side_effects": ["mixed-code", "mixed-data", "corrupt-data-payload"],
            "loader_reference_code": p["code"], "candidate_code": c["code"], "production_selected": False}


def legacy_link(label, projections, at, catalog):
    # These encodings are explicitly bounded hypotheses, not a historical recipe.
    digest(label, at)
    if catalog:
        eq(label, LABEL27[at], "W27 catalogue label: " + at)
    name0, obj0 = projections[0]
    result = {"recorded": label, "canonical": sha(canon(obj0)), "canonical_projection": name0}
    for name, obj in projections:
        for codec, data in (("compact", canon(obj)),
                            ("spaced", json.dumps(obj, sort_keys=True).encode()),
                            ("indent2", json.dumps(obj, sort_keys=True, indent=2).encode())):
            for suffix in (b"", b"\n"):
                if sha(data + suffix) == label:
                    return result | {"matched": name + "/" + codec + ("+LF" if suffix else "")}
    require(catalog, "W27 digest not reproduced: " + at)
    return result | {"matched": None, "limit": "Pinned historical label; encoding not reproduced"}


@dataclass(frozen=True)
class Reference:
    cohort: dict
    capacity: dict
    builder: dict
    boot_sha: str
    pair_sha: str
    child_pre: dict
    child_data: str
    report: dict


def history(b26, c26, b27, p27, *, catalog=False):
    b, c, w, p = (doc.obj for doc in (b26, c26, b27, p27))
    if catalog:
        eq([b26.sha256, p27.sha256], [BOOT26_SHA, PAIR27_SHA], "catalogue file hashes")
    passive(b, "W26")
    passive(w, "W27")
    eq([b["schema"], b["scope"], b["forced_ready"], c["physical"]],
       ["w26-pool-cold/v1", "two-loader-resets/normal-cold/pre-use-pool-initialization", False, False],
       "W26 schema/scope")
    eq([w["schema"], w["scope"]],
       ["w27-secondary-cold/v1", "two-fresh-checked-resets/passive-secondary-public-edges"], "W27 schema/scope")
    digest(w["caller_evidence"], "W27 caller evidence reference")
    digest(b["pair"], "W26 pair reference")
    eq([c["boot"], w["previous"], w["pair"], c["pair"], p["build"]["parent"]],
       [b26.sha256, b26.sha256, p27.sha256, b["pair"], b["pair"]], "history file links")
    eq(b["sites"], S26, "W26 site catalogue")
    eq(w["sites"], S27, "W27 site catalogue")
    for root in (b["cohorts"], c["cohorts"], b["initializer"], w["cohorts"]):
        shape(root, "parent child", "historical sides")
    full, neutral, caps = {}, {}, {}
    for side in SIDES:
        full[side] = full_cohort(b["cohorts"][side], "W26." + side)
        neutral[side] = neutral_initializer(b["initializer"][side], side)
        caprow = c["cohorts"][side]
        shape(caprow, "reads samples", "W26 capacity." + side)
        caps[side] = {"cell": c["cell"]} | caprow
        eq(caps[side], CAP, "W26 capacity: ordinary hart-0 read locus/count/value and samples")
    eq(full["parent"], full["child"], "W26 full non-image cohort parity")
    eq(neutral["parent"], neutral["child"], "W26 implementation-neutral builder parity")
    cf, cap, builder = full["child"], caps["child"], b["initializer"]["child"]
    parent, child = (w["cohorts"][side] for side in SIDES)
    for side, row in zip(SIDES, (parent, child)):
        at = "W27." + side
        shape(row, "allocated_ids builder capacity descriptor_effects first inherited_cohort park pre visits", at)
        pre_image(row["pre"], at + ".pre")
        eq(row["first"], FIRST27, at + ": caller entry PC and original RA")
        eq(row["visits"], VISITS27, at + ": named coverage/dispatch")
        eq([row["allocated_ids"], row["descriptor_effects"], row["park"]],
           [cf["allocated_id_count"], cf["descriptor_count"], cf["parked_samples"][-1]], at + ": effects/park")
    eq(parent["pre"], b["cohorts"]["child"]["pre"], "W27 cold parent is W26 child")
    eq([p["build"]["parent_code"], child["pre"]["code"]["sha256"]],
       [parent["pre"]["code"]["sha256"], CODE27_SHA], "W27 direct image lineage")
    links = {}
    for key, projections in {
        "inherited_cohort": [("full-minus-pre", cf)],
        "builder": [("W26-child", builder), ("W26-neutral", neutral["child"])],
        "capacity": [("cell-and-row", cap), ("W26-row", c["cohorts"]["child"])],
    }.items():
        eq(parent[key], child[key], "W27 parent/child " + key)
        links[key] = legacy_link(child[key], projections, key, catalog)
    published = loader(p, child["pre"], "W27 loader")
    return Reference(cf, cap, builder, b27.sha256, p27.sha256, child["pre"], p["build"]["data"], {
        "w26": {"pool_stores_from_summary": sum(v["halfwords"] for v in builder["loops"].values()) +
                sum(marker[0] == "store" for marker in builder["sequence"]),
                "allocated_ids": cf["allocated_id_count"], "descriptor_events": cf["descriptor_count"],
                "capacity": cap, "parked_harts": len(PARK["parked"]), "hart2_passive_worker_entries": 1},
        "w27": {"inherited_links": links, "observed_caller_entries": FIRST27,
                "named_secondary_dispatch_hits": 0, "caller_resumption": "not established by s4",
                "cold_parent_code": parent["pre"]["code"]["sha256"], "loader": published},
    })


def regs(values, at):
    for v in vector(values, 32, at):
        uint(v, 64, at)
    eq(values[0], 0, at + ": x0")
    return values


def abi(observed, standalone, at):
    shape(observed, "entry resume rejoins" + ("" if standalone else " first_getter"), at)
    pcs = [STAND_RET] if standalone else CUTS
    entry_h, entry_pc, entry_regs = vector(observed["entry"], 3, at + ".entry")
    ret_h, ret_pc, ret_regs = vector(observed["resume"], 3, at + ".resume")
    start = regs(entry_regs, at + ".entry")
    end = regs(ret_regs, at + ".resume")
    target = uint(start[1], 32, at + ": original RA")
    pc = STAND if standalone else BUILDER
    eq([entry_h, entry_pc], [0, pc], at + ": public entry")
    require(target != 0 and target % 2 == 0 and not pc <= target < (STAND_RET + 2 if standalone else 0x84004f4a)
            and not SUPPORT[0] <= target < SUPPORT[1], at + ": original RA must be outside the body/helper")
    eq([ret_h, ret_pc, end[2], end[3]], [entry_h, target, start[2], start[3]], at + ": original-RA resumption")
    for row, cut in zip(vector(observed["rejoins"], len(pcs), at), pcs):
        rejoin_pc, snapshot = vector(row, 2, at + ".rejoin")
        eq(rejoin_pc, cut, at + ": native rejoin PC")
        regs(snapshot, at + ".rejoin")
        if standalone:
            eq([snapshot[10], end[10]], [start[10], start[10]], at + ": void a0 preserved")
    if not standalone:
        eq(target, PUBLIC[0][-1], at + ": W26 public caller")
        g = regs(observed["first_getter"], at + ".first_getter")
        eq([g[10], g[1], g[2], g[3]], GETTERS[0] + [start[3]], at + ": installed getter ABI")
    return start


def store(row, at):
    tag, hart, pc, addr, width, value = vector(row, 6, at)
    require(tag == "store" and type(hart) is int and hart == 0, at + ": not an ordinary hart-0 store")
    uint(pc, 32, at)
    uint(addr, 32, at)
    require(type(width) is int and width in (2, 4) and addr % width == 0 and pc % 2 == 0,
            at + ": width/alignment")
    uint(value, 8 * width, at)
    return pc, addr, width, value


def fixed_store(row, side, region, expected, at):
    pc, addr, width, value = store(row, at)
    lower, upper = region if side == "parent" else SUPPORT
    require(lower <= pc < upper, at + ": fixed-store PC provenance")
    require((addr, width, value) == expected, at + ": fixed-store cell/width/value")


def replay(row, side, builder):
    at = "W28 cold." + side
    start = abi(row["abi"], False, at + ".abi")
    gp = uint(start[3], 32, at + ": GP")
    # Three fill markers expand to all individual store observations.
    stream = iter(vector(row["trace"], POOL_STORES + 6, at + ".trace"))
    writes, getters, fill = 0, {}, {}
    for mark in builder["sequence"]:
        tag = mark[0]
        where = at + "." + str(mark[1])
        if tag == "getter":
            _, selector, ra = mark
            obs = vector(next(stream, None), 6, where)
            eq(obs[:5], ["getter", selector, ra, GETTERS[0][2], start[1]], where + ": observed getter/frame")
            getters[f"{selector:x}"] = uint(obs[5], 32, where + ": actual returned a0")
        elif tag == "store":
            _, role, width, value = mark
            if role in DESC_ADDR:
                addr, lower, upper = DESC_ADDR[role], 0x84004e78, 0x84004ec6
            else:
                addr, lower, upper = FIXED[role]
                if addr < 0x1000:
                    addr += gp
            wanted = getters[value] if type(value) is str else value
            fixed_store(next(stream, None), side, (lower, upper), (addr, width, wanted), where)
            writes += 1
        elif tag == "fill":
            _, role, count, _ = mark
            expected = builder["loops"][role]
            observed, order = {}, hashlib.sha256()
            for _ in range(count):
                pc, addr, width, value = store(next(stream, None), where)
                require(pc in expected["store_pcs"] and width == 2 and addr not in observed,
                        where + ": inherited fill PC, width or duplicate cell")
                observed[addr] = value
                order.update(struct.pack("<III", addr, width, value))
            lower, upper = min(observed), max(observed)
            require(upper - lower == 2 * (count - 1), where + ": noncontiguous halfwords")
            if role != "zero":
                eq(lower, getters["8a" if role == "small" else "12"], where + ": fill base/observed getter")
            else:
                require(not any(observed.values()), where + ": resident fill is not zero")
            contents = sha(b"".join(struct.pack("<H", observed[a]) for a in range(lower, upper + 1, 2)))
            eq(contents, expected["contents"], where + ": W26 contents SHA-256")
            fill[role] = {"stores": count, "contents": contents, "observed_order_sha256": order.hexdigest()}
            writes += len(observed)
        else:
            eq(next(stream, None), mark, where + ": resident/wait observation")
    end = object()
    require(next(stream, end) is end and writes == POOL_STORES, at + ": pool-data store total/trailing event")
    return {"observed_pool_data_stores": writes, "fills": fill, "getter_returns": getters}


def w28(bundle, ref):
    doc = bundle.obj
    shape(doc, "schema previous physical observer_writes forced_ready pair cold fixture", "W28")
    passive(doc, "W28")
    eq([doc["schema"], doc["previous"], doc["forced_ready"]],
       ["w28-cohorts-observed/v1", ref.boot_sha, False], "W28 schema, previous or forced ready")
    cold, pair = doc["cold"], doc["pair"]
    shape(cold, "parent child", "W28 cold")
    build = pair["build"]
    eq([build["parent"], build["parent_code"], build["parent_data"]],
       [ref.pair_sha, ref.child_pre["code"]["sha256"], ref.child_data], "W28 direct build lineage")
    checked, pre = {}, {}
    for side in SIDES:
        row = cold[side]
        at = "W28 cold." + side
        shape(row, "cohort capacity initializer reach abi trace", at)
        eq(full_cohort(row["cohort"], at), ref.cohort, at + ": W26 full cohort inheritance")
        eq(row["capacity"], ref.capacity, at + ": W26 capacity inheritance")
        eq(row["initializer"], ref.builder, at + ": W26 child summary and ordered digest labels")
        eq(row["reach"], {"first": FIRST27, "visits": VISITS27, "standalone_entries": 0},
           at + ": passive caller/edge/standalone reach")
        pre[side] = row["cohort"]["pre"]
        checked[side] = replay(row, side, ref.builder)
    eq(pre["parent"], ref.child_pre, "W28 cold parent pre-image")
    require(pre["child"]["code"]["sha256"] != pre["parent"]["code"]["sha256"], "W28 child code equals direct parent")
    eq(checked["parent"], checked["child"], "W28 cold ordered fills and observed getter parity")
    eq(cold["parent"]["abi"], cold["child"]["abi"], "W28 cold architectural register parity")
    published = loader(pair, pre["child"], "W28 loader")
    fixture = doc["fixture"]
    shape(fixture, "scope physical cohorts", "W28 standalone fixture")
    eq([fixture["scope"], fixture["physical"]], ["private-idle-standalone", False], "W28 fixture scope")
    f = fixture["cohorts"]
    shape(f, "parent child", "W28 fixture cohorts")
    for side in SIDES:
        at = "W28 standalone fixture." + side
        row = f[side]
        shape(row, "code abi trace", at)
        eq(row["code"], pre[side]["code"]["sha256"], at + ": code identity")
        abi(row["abi"], True, at + ".abi")
        for obs, (_, addr, value) in zip(vector(row["trace"], 8, at + ".trace"), DESC):
            fixed_store(obs, side, (STAND, STAND_RET), (addr, 4, value), at)
    eq(f["parent"]["abi"], f["child"]["abi"], "W28 fixture architectural register parity")
    return {"cold": checked, "cold_standalone_entries": 0, "named_secondary_dispatch_hits": 0,
            "caller_resumption": "not established by named reach counts",
            "standalone_private_fixture": {"stores_per_side": 8, "original_ra_resumption": True},
            "loader": published}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--w26", default=os.getenv("W26_HERE"), type=Path, help="W26 checkpoint directory")
    p.add_argument("--w27", default=os.getenv("W27_HERE"), type=Path, help="W27 checkpoint directory")
    p.add_argument("--w28", type=Path, help="normalized observations JSON; relative to W28_HERE if set")
    p.add_argument("--check-local-code", action="store_true", help="also hash pre-existing local CODE files from the environment")
    args = p.parse_args(argv)
    if args.w26 is None or args.w27 is None or (args.check_local_code and args.w28 is None):
        p.error("W26 and W27 directories are required; local CODE comparison also needs --w28")
    try:
        ref = history(Document.read(args.w26 / "BOOT.json"), Document.read(args.w26 / "CAPACITY.json"),
                      Document.read(args.w27 / "BOOT.json"), Document.read(args.w27 / "PAIR.json"), catalog=True)
        report = ref.report | {"w28": {"status": "not supplied"}}
        if args.w28 is not None:
            bundle = Document.read(Path(os.getenv("W28_HERE", ".")) / args.w28, limit=24 * 1024 * 1024)
            report["w28"] = w28(bundle, ref)
            if args.check_local_code:
                parent = ref.child_pre["code"]["sha256"]
                child = report["w28"]["loader"]["candidate_code"]
                for name, expected in (("W28_PARENT_CODE", parent), ("W28_CHILD_CODE", child),
                                       ("W28_SELECTED_CODE", child)):
                    require(bool(os.getenv(name)), name + " not set")
                    eq(sha(bounded_file(os.environ[name], 1099244)), expected, name + ": local SHA-256")
                report["w28"]["local_code_digests_matched"] = True
        print(json.dumps(report, sort_keys=True, indent=2))
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError) as e:
        print(f"evidence rejected: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
