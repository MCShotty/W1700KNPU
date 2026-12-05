"""Read and compare the final W25/W26 cold checkpoint JSONs. No guest I/O."""

import argparse
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

import w26_boot as chk

CHECKPOINTS = Path("research/checkpoints")
W25_DIR = "2026-12-05-npu-id-return"
W26_DIR = "2026-12-05-npu-pool-init"
LIMIT = 256 * 1024                    # bytes per actual JSON document
W25_BOOT_SHA = "01240007298708471d301e7bbacfbb695225007104c0996bde64d13a9c640135"
W26_PAIR_SHA = "f61f955d695863bdbdd8d21d1636dc453cf63ed6c41b7f9b9d6b8690ac1a3550"
SCOPE = "two-loader-resets/normal-cold/pre-use-pool-initialization"
RETURN_LINK, FRAME_SP = 0x84000170, 2214731200
GETTERS = ((0x8a, 0x84004eca), (0x12, 0x84004eee), (0x1d, 0x84004f2c))
READS = [[0x84004f0a, False], [0x84004f16, True]]
# Producer label, checker phase, saved RA at the native rejoin, route-to-C
# link offset (routes.S, norvc), and observed SH offset from the paired body.
COLD = (
    ("small", "secondary", 0x84004eca, 0x4c, 8),
    ("regular", "regular", 0x84004eee, 0x4c, 8),
    ("zero", "scratch", 0x84004f16, 0x54, 12),
)


def actual_inputs(root=None, *, w25_here=None, w26_here=None):
    """Return (W25 BOOT, W26 BOOT, W26 PAIR) as bounded original JSON bytes.

    Pass the result to w26_boot.check(*inputs) or check_actual(*inputs).
    Original bytes let the comparator authenticate the predecessor and pair,
    rather than trusting a caller's digest claim over re-encoded objects.
    """
    w26_here = w26_here or os.environ.get("W26_HERE")
    if not w26_here:
        root = root or os.environ.get("W26_ROOT")
        if root is not None:
            w26_here = Path(root) / CHECKPOINTS / W26_DIR
        else:
            cwd = Path.cwd()
            dirs = (cwd, *cwd.parents, *Path(__file__).resolve().parents)
            candidates = (d / CHECKPOINTS / W26_DIR for d in dirs)
            w26_here = next((d for d in candidates if (d / "PAIR.json").is_file()),
                            cwd / CHECKPOINTS / W26_DIR)
    w26_here = Path(w26_here)
    w25_here = Path(w25_here or os.environ.get("W25_HERE") or w26_here.with_name(W25_DIR))
    return tuple(chk.read_json_bytes(path, LIMIT) for path in (
        w25_here / "BOOT.json", w26_here / "BOOT.json", w26_here / "PAIR.json"))


def _exact(got, want, where):
    chk.need(chk.same(got, want), f"{where}: missing or mismatching evidence")


def _layout(build, pre):
    symbols = build["symbols"]

    def span(name):
        s = symbols[name]
        return [s["pc"], s["pc"] + s["bytes"]]

    loops = {}
    phases = [(r[0], r[1]) for r in COLD] + [("reset", "reinit")]
    for label, phase in phases:
        site, join, _, count = chk.PHASES[phase]
        row = build["loops"][label]
        _exact([row["site"], row["join"], row["halfwords"]], [site, join, count],
               f"PAIR.build.loops.{label}")
        body = "w26_zero_fill" if label == "zero" else "w26_index_fill"
        loops[phase] = dict(adapter=span(f"w26_{label}_route"), body=span(body))
    chk.check_layout(dict(schema=chk.LAYOUT_SCHEMA, pre=pre, loops=loops))
    return loops


@lru_cache(maxsize=3)
def _loop_digests(count, clear):
    # loop_trace.py hashes relative byte offsets and halfword values, not the
    # absolute-address/width records of the detailed synthetic interface.
    ordered = hashlib.sha256()
    contents = bytearray(2 * count)
    effect = struct.Struct("<IH")
    for i in range(count):
        value = 0 if clear else i
        ordered.update(effect.pack(2 * i, value))
        struct.pack_into("<H", contents, 2 * i, value)
    return ordered.hexdigest(), hashlib.sha256(contents).hexdigest()


def _sequence(loops):
    """Specification used for comparison only; never emitted as evidence."""
    def store(name, width, value):
        return ["store", name, width, value]

    def fill(key):
        return ["fill", key, loops[key]["halfwords"], loops[key]["ordered"]]

    rows = []
    for role, value in (("secondary-pop", 0x1c), ("secondary-put", 0x1d),
                        ("regular-pop", 0x13), ("regular-put", 0x14)):
        rows.extend((store(role + "-selector", 4, value), store(role + "-companion", 4, 0)))
    return rows + [
        ["getter", *GETTERS[0]], store("secondary-pointer", 4, "8a"), fill("small"),
        store("secondary-consumer", 2, 0), store("secondary-producer", 2, 0),
        ["getter", *GETTERS[1]], store("regular-pointer", 4, "12"), fill("regular"),
        ["resident", *READS[0]], ["wait", 100, 0x84004f16], ["resident", *READS[1]],
        fill("zero"), ["getter", *GETTERS[2]], store("last-pointer", 4, "1d"),
        store("regular-consumer", 2, 0), store("regular-producer", 2, 0),
    ]


def _initializer(obs, side, layout):
    context = f"W26 BOOT.initializer.{side}"
    fields = ("getters loops pointer_publications_match public reinit_public_entries "
              "rejoin_order resident_reads sources wait_entries")
    chk.keys(obs, fields + (" sequence" if type(obs) is dict and "sequence" in obs else ""), context)

    def exact(field, want):
        _exact(obs[field], want, f"{context}.{field}")

    # These are the recorded code hooks in pool_boot.py, not decoded edges.
    exact("public", [["entry", 0, chk.BOOT, RETURN_LINK], ["returned", 0, RETURN_LINK, 0]])
    exact("getters", [[selector, link, FRAME_SP] for selector, link in GETTERS])
    exact("pointer_publications_match", True)
    exact("resident_reads", READS)
    exact("wait_entries", 1)
    exact("reinit_public_entries", 0)
    order = [row[0] for row in COLD]
    exact("rejoin_order", order)
    chk.keys(obs["loops"], " ".join(order), f"{context}.loops")
    expected_sources, tables = [], {}
    for label, phase, ra, link_offset, sh_offset in COLD:
        site, rejoin, _, count = chk.PHASES[phase]
        ordered, contents = _loop_digests(count, label == "zero")
        store_pc = site
        if side == "child":
            route, body = (layout[phase][k] for k in ("adapter", "body"))
            link, store_pc = route[0] + link_offset, body[0] + sh_offset
            chk.need(route[0] <= link - 4 < link < route[1] and chk.within(store_pc, body),
                     f"{label}: C link or store outside its paired symbol")
            expected_sources.append(dict(loop=label, entry=body[0], link=link, count=count))
        got = obs["loops"][label]
        _exact(got, dict(halfwords=count, all_registers_matched=True, ra=ra, sp=FRAME_SP,
                         rejoin=rejoin, ordered=ordered, contents=contents, store_pcs=[store_pc]),
               f"{context}.loops.{label}")
        tables[phase] = got
    # The entries must come from the active-loop C-entry hooks, as must the
    # stores and native rejoin above. The link is NOT a sampled C return edge.
    exact("sources", expected_sources)
    sequence = obs.get("sequence")
    if "sequence" in obs:
        exact("sequence", _sequence(obs["loops"]))
    invocation = dict(
        entry_pc=obs["public"][0][2], entry_ra=obs["public"][0][3], caller_pc=None,
        return_pc=None, continuation=obs["public"][1][2], returned=obs["public"][1][3],
        getters=[dict(selector=selector, entry_pc=chk.GETTER, link=link, sp=sp,
                      continuation_checked=True, return_pc=None, result=None)
                 for selector, link, sp in obs["getters"]],
        sources=obs["sources"], tables=tables, rejoin_order=obs["rejoin_order"],
        pointer_publications_match=obs["pointer_publications_match"],
        wait=dict(slot=chk.SLOT, reads=len(obs["resident_reads"]), delays=obs["wait_entries"],
                  resident_reads=obs["resident_reads"]),
        sequence=sequence, fixed_stores=None if sequence is None else sum(r[0] == "store" for r in sequence),
    )
    return dict(public_calls=1, getter_calls=len(obs["getters"]), implementation_calls=len(tables),
                c_entries=len(obs["sources"]), table_stores=sum(r["halfwords"] for r in tables.values()),
                invocations=[invocation])


def check_actual(w25_bytes, w26_bytes, pair_bytes):
    """Validate original JSON bytes, returning a compact, observation-only report."""
    inputs = (w25_bytes, w26_bytes, pair_bytes)
    chk.need(all(type(b) is bytes and len(b) <= LIMIT for b in inputs), "actual JSON byte budget/type")
    previous, boot_sha, pair_sha = (hashlib.sha256(b).hexdigest() for b in inputs)
    _exact(previous, W25_BOOT_SHA, "W25 BOOT SHA-256")
    _exact(pair_sha, W26_PAIR_SHA, "W26 PAIR SHA-256")
    w25, w26, pair = (chk.decode_json(b) for b in inputs)

    chk.keys(w26, "schema scope pair previous physical forced_ready observer_writes sites cohorts initializer", "W26 BOOT")
    for field, value in dict(schema="w26-pool-cold/v1", scope=SCOPE, pair=pair_sha, previous=previous,
                             physical=False, forced_ready=False, observer_writes=False, sites=w25["sites"]).items():
        _exact(w26[field], value, "W26 BOOT." + field)
    chk.keys(w26["cohorts"], "parent child", "W26 BOOT.cohorts")
    chk.keys(w26["initializer"], "parent child", "W26 BOOT.initializer")

    baseline = w25["cohorts"]["child"]  # W25, not the W24 cohort in W25 BOOT
    old_pre = baseline["pre"]
    _exact(old_pre, chk.w25_pre(), "W25 direct-parent pre-image")
    build = pair["build"]
    _exact(build["parent"], w25["pair"], "direct parent PAIR pin")
    _exact(build["parent_code"], old_pre["code"]["sha256"], "direct parent CODE pin")
    # pool_pair.views(): loader.rows.parent is the selected comparison image,
    # NOT the direct W25 input. The experimental reset uses rows.candidate.
    candidate = pair["loader"]["rows"]["candidate"]
    for field, value in dict(code=build["code"], copied=build["code"], data=build["data"],
                             checked_pair=True, published=True, exposed=True, result=0).items():
        _exact(candidate[field], value, "W26 PAIR.loader.rows.candidate." + field)
    new_pre = dict(code=dict(old_pre["code"], sha256=candidate["copied"]),
                   runtime_data=dict(old_pre["runtime_data"], sha256=candidate["runtime_data"]))
    layout = _layout(build, new_pre)

    observations = {}
    for side, pre in (("parent", old_pre), ("child", new_pre)):
        context = f"W26 BOOT.cohorts.{side}"
        row = w26["cohorts"][side]
        chk.keys(row, " ".join(baseline), context)
        for k, value in baseline.items():
            _exact(row[k], pre if k == "pre" else value, f"{context}.{k}")
        observations[side] = _initializer(w26["initializer"][side], side, layout)

    a, b = (observations[k] for k in ("parent", "child"))
    seq_a, seq_b = (r["invocations"][0]["sequence"] for r in (a, b))
    _exact(seq_b, seq_a, "paired cold chronology")

    def zero():
        return dict(chk.summarize([]), c_entries=0)

    harts = {}
    # Global public-entry hooks were armed. One boot invocation was attributed
    # to hart 0; no reinit entry at all. Getter/C counts are scoped to boot.
    for hart in chk.HARTS:
        harts[hart] = dict(
            boot=dict(w25=a if hart == "0" else zero(), w26=b if hart == "0" else zero(),
                      comparison="matched" if hart == "0" else "covered-zero",
                      wait_comparison=["matched"] if hart == "0" else []),
            reinit=dict(w25=zero(), w26=zero(), comparison="covered-zero"),
        )
    return dict(
        schema="w26-pool-actual-result/v1", scope=SCOPE,
        inputs=dict(w25_boot_sha256=previous, w26_boot_sha256=boot_sha, w26_pair_sha256=pair_sha),
        pins=dict(w25=old_pre, w26=new_pre, w26_elf_sha256=build["elf"],
                  w25_raw_data_sha256=build["parent_data"], w26_raw_data_sha256=build["data"]),
        inherited={k: v for k, v in baseline.items() if k != "pre"}, sites=w26["sites"], harts=harts,
        sequence_comparison="unobserved" if seq_a is None else "matched",
        cold_reinit_public_entries={k: w26["initializer"][side]["reinit_public_entries"]
                                    for k, side in (("w25", "parent"), ("w26", "child"))},
        separate_pre_use_reinit="unobserved",
    )


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, help="checkout containing the checkpoint JSONs")
    args = ap.parse_args(argv)
    try:
        report = check_actual(*actual_inputs(args.root))
    except (chk.EvidenceError, OSError) as exc:
        print(f"actual_cold: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
